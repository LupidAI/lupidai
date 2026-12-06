// Phase 3: Tool call policy evaluation.

use crate::response::DetectedToolCall;

/// Per-agent governance posture (GOVERNED-CAPABILITY-LIFECYCLE Phase A).
///
/// Local to this crate because `agentum-llm-filter` intentionally has NO
/// `agentum-core` / `agentum-authz` dependency (keeps cloud deps out of
/// shield-proxy). Mirrors `agentum_core::models::agent::GovernancePosture`;
/// the gateway / R22 caller maps from the core enum at the call site.
///
/// Governs how the Gate-1 declared-tools fence treats undeclared tools:
///
/// * `Inherit` — EXACT legacy behavior: empty `declared_tools` is
///   unconstrained (no fence); a non-empty set blocks undeclared tools. This
///   is the default when the caller has no posture (byte-for-byte unchanged).
/// * `Observe` — learning mode: evaluate but NEVER block; an undeclared tool
///   yields a would-deny signal (`ToolCallDecision::would_block = true`,
///   `allowed = true`) even with a non-empty declared set.
/// * `Enforce` — default-deny: block undeclared tools, and an EMPTY declared
///   set means deny-ALL-tools (NOT unconstrained).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GovernancePosture {
    /// NULL / inherit — preserve the exact legacy fence behavior.
    #[default]
    Inherit,
    /// Learning mode — evaluate, never block, emit would-deny.
    Observe,
    /// Default-deny — block undeclared, empty declared = deny-all-tools.
    Enforce,
}

/// Per-tool-call allow/block decision.
#[derive(Debug, Clone)]
pub struct ToolCallDecision {
    pub tool_call: DetectedToolCall,
    pub allowed: bool,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A (Observe mode): `true` when the
    /// Gate-1 declared-tools fence WOULD have blocked this tool but the agent's
    /// posture is learning-only, so it was allowed through. The caller emits a
    /// `would_block` / observed audit. Always `false` under Inherit / Enforce
    /// (those either allow cleanly or hard-block).
    pub would_block: bool,
    /// Populated on deny — human-readable reason.
    pub reason: Option<String>,
    /// G2 — canonical MCP resource (`mcp/{server_id}/{tool}`) when the tool
    /// parsed as an MCP call and the server resolved. `None` for built-in /
    /// non-MCP tools. Audit-attribution only — does not affect `allowed`.
    pub resource: Option<String>,
    /// G2 — canonical MCP `server_id` paired with `resource`. `None` for
    /// non-MCP tools. Audit-attribution only.
    pub server_id: Option<String>,
    /// Task B: per-sub-action shell evaluation carried from the Gate-2
    /// verdict ([`ToolCallVerdict::shell`]). `None` for non-shell tools and
    /// for decisions made before Gate-2 ran (Gate-1 deny). Audit-only.
    pub shell: Option<crate::shell_parse::ShellEvaluation>,
}

/// G2 — the verdict a policy closure returns for one tool call. Carries the
/// allow/deny bool plus the canonical MCP attribution (`resource` +
/// `server_id`) the closure resolved. Non-MCP / built-in tools return `None`
/// for both attribution fields. The attribution NEVER changes `allowed`.
#[derive(Debug, Clone, Default)]
pub struct ToolCallVerdict {
    pub allowed: bool,
    /// F-26-MCP (C3-FIX-7): `true` when the Gate-2 closure (e.g. the R22 MCP
    /// fence) WOULD have denied this tool but the agent's governance posture is
    /// learning-only (Observe), so it was let through (`allowed = true`). The
    /// caller ORs this into the per-call `ToolCallDecision::would_block` so the
    /// audit labels the call `llm_tool_call_observed` / `would_block` instead of
    /// a false `blocked` + CRITICAL alert. Defaults to `false` so every existing
    /// non-MCP caller (and `Default` / `plain()`) is byte-for-byte unaffected;
    /// only an Observe-mode would-block flips it true.
    pub would_block: bool,
    pub resource: Option<String>,
    pub server_id: Option<String>,
    /// Task 2b: an operator-facing deny reason the closure wants recorded
    /// instead of the generic "tool not authorized by policy: <tool>" — e.g.
    /// which per-command shell sub-action (`tool:bash:curl`) denied. Read
    /// when `allowed == false`, and (Task G) when `allowed && would_block` —
    /// an observe-softened allow — where it explains what WOULD have been
    /// denied. `None` keeps the generic reason / no reason, so every
    /// existing caller is byte-for-byte unaffected.
    pub deny_reason: Option<String>,
    /// Task B: for a shell tool call, the evaluation of EVERY sub-action
    /// (`tool:<shell>` + each `tool:<shell>:<bin>[:<verb>]`) plus the raw
    /// command, for audit. `None` for non-shell tools and every closure that
    /// doesn't parse shell commands (cloud gateway, PDP). Audit-only — never
    /// changes `allowed`. The raw command inside MUST be DLP-redacted before
    /// it reaches an audit event.
    pub shell: Option<crate::shell_parse::ShellEvaluation>,
}

impl ToolCallVerdict {
    /// Allow/deny with no MCP attribution (built-in / non-MCP tool). Never a
    /// would-block (the would-block signal only comes from a posture-aware
    /// Gate-2 fence — see [`ToolCallVerdict::would_block`]).
    pub fn plain(allowed: bool) -> Self {
        Self {
            allowed,
            would_block: false,
            resource: None,
            server_id: None,
            deny_reason: None,
            shell: None,
        }
    }
}

/// Context needed for tool call evaluation — threaded from the gateway enforcer.
pub struct EvalContext<'a> {
    pub agent_id: &'a str,
    pub session_id: &'a str,
    pub tenant_id: &'a str,
    pub declared_tools: &'a [String],
    pub trust_level: &'a str,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A: the agent's governance posture.
    /// Defaults to `Inherit` (the legacy fence) so existing call sites that
    /// build `EvalContext` via `..Default::default()`-style updates — or that
    /// have not yet wired the posture — keep the exact current behavior.
    pub posture: GovernancePosture,
}

/// Canonical MCP tool-name wire delimiters (agnosticism seam, G8).
///
/// Frameworks flatten a `{server}/{tool}` MCP name into one of two live wire
/// shapes before it reaches the LLM. These constants are the SINGLE definition
/// of those delimiters — every parser that recognizes an MCP wire-name
/// (`is_mcp_marker` here, `agentum_pdp::proxy::parse_mcp_tool_name`, and
/// `agentum_pdp::state::mcp_bare_tool`) references them so the shapes cannot
/// drift apart. `agentum-authz` keeps a documented mirror (it has no dependency
/// on this crate by design — see `warn_legacy_mcp_action_vocab`).
///   - LLM-plane (e.g. LobeChat): `<ident>{SEP}<tool>{SUFFIX}` (`a____read____mcp`)
///   - SDK: `<tool>{INFIX}<server>` (`read_mcp_fs`)
///
/// R23: the definitions live in `agentum_policy_model::action` (the one
/// vocabulary every plane shares); they stay exported from here.
pub use agentum_policy_model::action::{MCP_LLM_PLANE_SEP, MCP_LLM_PLANE_SUFFIX, MCP_SDK_INFIX};

/// R-MCP-1: pure string check for an MCP-namespaced LLM-plane tool name.
///
/// Recognizes the two live wire shapes and MUST stay in exact lock-step with
/// `agentum_pdp::proxy::parse_mcp_tool_name` (the Gate-2 MCP-fence detector) so
/// a tool that Gate-1 skips here is one the Gate-2 closure will treat as MCP:
///   - LobeChat LLM-plane: `<ident>____<tool>____mcp` (non-empty `ident` + `tool`)
///   - SDK: `<tool>_mcp_<server>` (non-empty `tool` + `server`)
///
/// This is a **pure string predicate** with NO MCP-server knowledge — it never
/// resolves a `server_id` or consults a grant. It exists only to route an
/// MCP-shaped call to the correct fence (Gate-2), keeping `agentum-llm-filter`
/// free of any `agentum-mcp` / bundle dependency (crate convention: no cloud
/// deps so this ships to the endpoint shield-proxy).
///
/// Why this matters (R-MCP-1): MCP tools are authorized via the operator's MCP
/// **grant** (Gate-2), NOT via `declared_tools` (Gate-1). Operators declare
/// non-MCP function-calls; MCP wire-names are never in `declared_tools`. Running
/// the Gate-1 declared_tools fence against an MCP wire-name hard-blocks a
/// GRANTED MCP tool before the grant-fence ever runs — the two fences must be
/// independent. Detecting the marker here lets the caller route MCP tools past
/// Gate-1 straight to Gate-2.
///
/// R23: the wire shapes are parsed by
/// `agentum_policy_model::action::parse_mcp_wire_name`. That parser also
/// knows the Claude Code shape (`mcp__<server>__<tool>`), which is NOT a
/// marker here: the Gate-2 detector this predicate is in lock-step with
/// does not fence it, so skipping Gate-1 for it would leave such a tool
/// with no declared-tools check at all. A name with that prefix is a
/// marker only when it has one of the two shapes above.
pub fn is_mcp_marker(tool_name: &str) -> bool {
    use agentum_policy_model::action::{parse_mcp_wire_name, MCP_CLAUDE_CODE_PREFIX};
    if !tool_name.starts_with(MCP_CLAUDE_CODE_PREFIX) {
        return parse_mcp_wire_name(tool_name).is_some();
    }
    let non_empty = |a: &str, b: &str| !a.is_empty() && !b.is_empty();
    let llm_plane = tool_name
        .strip_suffix(MCP_LLM_PLANE_SUFFIX)
        .and_then(|stripped| stripped.split_once(MCP_LLM_PLANE_SEP))
        .is_some_and(|(id, tool)| non_empty(id, tool));
    let sdk = tool_name
        .split_once(MCP_SDK_INFIX)
        .is_some_and(|(tool, server)| non_empty(tool, server));
    llm_plane || sdk
}

/// Check if a tool name matches any entry in the declared_tools list.
///
/// Supports exact match and wildcard suffix:
///   - `"get_weather"` matches `"get_weather"` only
///   - `"stripe.*"` matches `"stripe.charges.create"`, `"stripe.refunds.list"`, etc.
///   - `"*"` matches everything
pub fn tool_in_declared(tool_name: &str, declared_tools: &[String]) -> bool {
    for decl in declared_tools {
        if decl == "*" || decl == tool_name {
            return true;
        }
        if let Some(prefix) = decl.strip_suffix(".*") {
            if tool_name.starts_with(prefix) && tool_name.len() > prefix.len() {
                // "stripe.*" matches "stripe.foo" but not "stripe" alone
                let rest = &tool_name[prefix.len()..];
                if rest.starts_with('.') || rest.starts_with('_') {
                    return true;
                }
            }
        }
    }
    false
}

/// Evaluate tool calls against declared_tools only (synchronous, no policy engine needed).
///
/// This is the first gate. The full `evaluate_tool_calls` with Cedar policy
/// integration is wired up in Phase 6 when the gateway is connected.
pub fn evaluate_tool_calls_simple(
    tool_calls: &[DetectedToolCall],
    ctx: &EvalContext<'_>,
) -> Vec<ToolCallDecision> {
    tool_calls
        .iter()
        .map(|tc| gate1_decision(tc, ctx))
        .collect()
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase A: the Gate-1 declared-tools fence,
/// branching on the agent's governance posture. Shared by both the simple and
/// the full (`evaluate_tool_calls`) paths so the two cannot drift.
///
/// Semantics (tool-name-agnostic — plain tools AND MCP wire-form names):
/// * **Inherit** — EXACT legacy behavior. An EMPTY `declared_tools` is the
///   "unconstrained" sentinel (no fence → allow). A non-empty set blocks
///   undeclared tools. This matches `agentum_authz::check_declared_tools`
///   (empty ⇒ Ok), the PDP engine fence, and the streaming tracker.
/// * **Observe** — learning mode: NEVER block. An undeclared tool is allowed
///   through with `would_block = true` (even with a non-empty declared set) so
///   the caller can emit a would-deny audit. Empty declared = unconstrained
///   (nothing to observe).
/// * **Enforce** — default-deny: undeclared tools are blocked, AND an EMPTY
///   declared set means deny-ALL-tools (NOT unconstrained).
fn gate1_decision(tc: &DetectedToolCall, ctx: &EvalContext<'_>) -> ToolCallDecision {
    let allow = |would_block: bool| ToolCallDecision {
        tool_call: tc.clone(),
        allowed: true,
        would_block,
        reason: None,
        resource: None,
        server_id: None,
        shell: None,
    };
    let block = || ToolCallDecision {
        tool_call: tc.clone(),
        allowed: false,
        would_block: false,
        reason: Some(format!("tool '{}' not in agent's declared_tools", tc.name)),
        resource: None,
        server_id: None,
        shell: None,
    };
    match ctx.posture {
        GovernancePosture::Inherit => {
            let unconstrained = ctx.declared_tools.is_empty();
            if unconstrained || tool_in_declared(&tc.name, ctx.declared_tools) {
                allow(false)
            } else {
                block()
            }
        }
        GovernancePosture::Observe => {
            // Never block. Empty = unconstrained (nothing to observe); a
            // non-empty set with the tool absent → allow + would_block.
            let unconstrained = ctx.declared_tools.is_empty();
            let in_declared = unconstrained || tool_in_declared(&tc.name, ctx.declared_tools);
            allow(!in_declared)
        }
        GovernancePosture::Enforce => {
            // Default-deny: empty declared = deny-ALL (do NOT treat empty as
            // unconstrained). A tool passes only if it matches the declared set.
            if tool_in_declared(&tc.name, ctx.declared_tools) {
                allow(false)
            } else {
                block()
            }
        }
    }
}

/// Full evaluation: declared_tools gate + Cedar policy check.
///
/// Requires the `PolicyEngine` which is in `agentum-authz` — we accept a
/// generic async callback to avoid coupling this crate to the authz crate.
pub async fn evaluate_tool_calls<F, Fut>(
    tool_calls: &[DetectedToolCall],
    ctx: &EvalContext<'_>,
    policy_check: F,
) -> Vec<ToolCallDecision>
where
    // (agent_id, action, tenant_id, arguments_json) -> verdict. Task 2b: the
    // tool-call arguments JSON lets an endpoint closure authorize per-command
    // shell sub-actions; closures that don't need it ignore the 4th arg.
    F: Fn(&str, &str, &str, &str) -> Fut,
    Fut: std::future::Future<Output = ToolCallVerdict>,
{
    let mut decisions = Vec::with_capacity(tool_calls.len());

    for tc in tool_calls {
        // ── R-MCP-1: route each tool to the CORRECT fence ───────────────────
        // The declared_tools fence (Gate-1) and the MCP grant-fence (Gate-2) are
        // INDEPENDENT fences and must not collide. An MCP-shaped tool name
        // (`<ident>____<tool>____mcp` / `<tool>_mcp_<server>`) is authorized by
        // the operator's MCP grant, carried in the Gate-2 policy closure — NOT
        // by `declared_tools` (operators declare non-MCP tools; MCP wire-names
        // are never in `declared_tools`). Running Gate-1 against an MCP wire-name
        // hard-blocks a GRANTED MCP tool before the grant-fence ever runs, and
        // audits it with the misleading "not in declared_tools" reason + empty
        // MCP attribution (F-MCP-2). So MCP-marked tools SKIP Gate-1 and go
        // straight to Gate-2, which resolves the canonical `mcp/{server_id}/{tool}`
        // resource + server_id and applies the grant. Non-MCP tools run Gate-1
        // exactly as before (byte-for-byte). This mirrors the PDP engine fence
        // (`agentum_pdp::engine`, `is_mcp_wire_form` skip). `is_mcp_marker` is a
        // pure string check kept in lock-step with the Gate-2 detector.
        //
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A: Gate-1 branches on the agent's
        // governance posture (Inherit/Observe/Enforce). `gate1_decision` is the
        // single source of truth shared with the simple path.
        //   - A Gate-1 hard block (Inherit/Enforce undeclared) short-circuits
        //     BEFORE the policy closure runs — exact legacy behavior for Inherit.
        //   - An Observe would-block ALLOWS at Gate-1 (would_block flagged) and
        //     STILL falls through to the Gate-2 policy closure: learning mode
        //     never blocks at Gate-1, but Gate-2 (grant/Cedar) still governs.
        let is_mcp = is_mcp_marker(&tc.name);
        let gate1_would_block = if is_mcp {
            // MCP tool: bypass the declared_tools allowlist entirely; Gate-2
            // (grant + Cedar) is the sole fence. No would-block signal from
            // Gate-1 (declared_tools does not apply to MCP tools).
            false
        } else {
            let g1 = gate1_decision(tc, ctx);
            if !g1.allowed {
                decisions.push(g1);
                continue;
            }
            g1.would_block
        };

        // Gate 2: Cedar policy — action is "tool:<name>". For MCP-marked tools
        // the closure (R22 `tool_call_allowed` / PDP fence) detects the marker,
        // resolves the server_id, applies the grant, and returns the canonical
        // MCP attribution + reason.
        let action = format!("tool:{}", tc.name);
        let verdict = policy_check(ctx.agent_id, &action, ctx.tenant_id, &tc.arguments).await;

        // F-26-MCP (C3-FIX-7): a Gate-2 would-block (Observe-mode MCP fence that
        // let the call through) must not be dropped. OR it with the Gate-1
        // would-block so the audit labels the call `observed` / `would_block`
        // rather than a false `blocked`.
        let would_block = gate1_would_block || verdict.would_block;

        if verdict.allowed {
            decisions.push(ToolCallDecision {
                tool_call: tc.clone(),
                allowed: true,
                would_block,
                // Task G: an observe-softened allow keeps its would-deny
                // explanation (`posture=observe …`) for the audit.
                reason: if verdict.would_block {
                    verdict.deny_reason
                } else {
                    None
                },
                resource: verdict.resource,
                server_id: verdict.server_id,
                shell: verdict.shell,
            });
        } else {
            decisions.push(ToolCallDecision {
                tool_call: tc.clone(),
                allowed: false,
                would_block,
                // The check runs the full fence (grant allow-list AND Cedar), so
                // a deny is often the per-tool GRANT, not a Cedar rule — don't
                // attribute it specifically to Cedar in the operator-facing notice.
                reason: Some(
                    verdict
                        .deny_reason
                        .unwrap_or_else(|| format!("tool not authorized by policy: {}", tc.name)),
                ),
                resource: verdict.resource,
                server_id: verdict.server_id,
                shell: verdict.shell,
            });
        }
    }

    decisions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::LlmProvider;

    fn make_tool_call(name: &str) -> DetectedToolCall {
        DetectedToolCall {
            id: format!("toolu_{name}"),
            name: name.to_string(),
            arguments: "{}".to_string(),
            provider: LlmProvider::Anthropic,
            index: 0,
        }
    }

    // ─── tool_in_declared ──────────────────────────────────────────────

    #[test]
    fn exact_match() {
        assert!(tool_in_declared("get_weather", &["get_weather".into()]));
    }

    #[test]
    fn no_match() {
        assert!(!tool_in_declared("delete_db", &["get_weather".into()]));
    }

    #[test]
    fn wildcard_all() {
        assert!(tool_in_declared("anything", &["*".into()]));
    }

    #[test]
    fn wildcard_prefix() {
        let declared = vec!["stripe.*".to_string()];
        assert!(tool_in_declared("stripe.charges.create", &declared));
        assert!(tool_in_declared("stripe.refunds", &declared));
        assert!(!tool_in_declared("stripex.charges", &declared));
    }

    #[test]
    fn empty_declared_tools() {
        assert!(!tool_in_declared("anything", &[]));
    }

    // ─── evaluate_tool_calls_simple ────────────────────────────────────

    #[test]
    fn simple_eval_allows_declared() {
        let tools = vec![make_tool_call("get_weather")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls_simple(&tools, &ctx);
        assert_eq!(decisions.len(), 1);
        assert!(decisions[0].allowed);
    }

    #[test]
    fn simple_eval_blocks_undeclared() {
        let tools = vec![make_tool_call("delete_database")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls_simple(&tools, &ctx);
        assert_eq!(decisions.len(), 1);
        assert!(!decisions[0].allowed);
        assert!(decisions[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("declared_tools"));
    }

    // MCP-R22-RESOLVE-GAP defect (B) regression: an EMPTY declared_tools list
    // is the "unconstrained" sentinel — the Gate-1 fence must NOT deny. This is
    // the bug that blocked a granted MCP tool (`search_issues`) on the zero-code
    // R22 plane with `DeclaredToolsMismatch` despite `declared_tools=[]`.
    #[test]
    fn simple_eval_empty_declared_is_unconstrained() {
        let tools = vec![make_tool_call("search_issues")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &[],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls_simple(&tools, &ctx);
        assert_eq!(decisions.len(), 1);
        assert!(
            decisions[0].allowed,
            "empty declared_tools must NOT deny — it is the unconstrained sentinel"
        );
    }

    #[test]
    fn simple_eval_mixed() {
        let tools = vec![
            make_tool_call("get_weather"),
            make_tool_call("delete_database"),
        ];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(decisions[0].allowed);
        assert!(!decisions[1].allowed);
    }

    // ─── evaluate_tool_calls (async with policy) ───────────────────────

    #[tokio::test]
    async fn async_eval_declared_and_policy_allow() {
        let tools = vec![make_tool_call("get_weather")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        // Policy always allows
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict::plain(true)
        })
        .await;
        assert!(decisions[0].allowed);
    }

    #[tokio::test]
    async fn async_eval_declared_but_policy_deny() {
        let tools = vec![make_tool_call("get_weather")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        // Policy denies everything
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict::plain(false)
        })
        .await;
        assert!(!decisions[0].allowed);
        assert!(decisions[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("not authorized"));
    }

    // F-26-MCP (C3-FIX-7): a Gate-2 verdict that ALLOWS through but flags
    // `would_block` (the Observe-mode MCP fence) must propagate onto the
    // decision so the caller audits it as observed/would_block — not allowed.
    #[tokio::test]
    async fn async_eval_gate2_would_block_propagates_on_allow() {
        let tools = vec![make_tool_call("get_weather")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        // Gate-2 lets the call through (allowed) but flags would_block — the
        // posture-aware MCP fence pass-through shape.
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict {
                allowed: true,
                would_block: true,
                resource: None,
                server_id: None,
                deny_reason: None,
                shell: None,
            }
        })
        .await;
        assert!(decisions[0].allowed, "observe pass-through is allowed");
        assert!(
            decisions[0].would_block,
            "Gate-2 would_block must propagate onto the decision"
        );
    }

    // Task G: an observe-softened allow carries the closure's would-deny
    // explanation as its reason; a plain allow still carries none.
    #[tokio::test]
    async fn async_eval_observe_softened_allow_keeps_reason() {
        let tools = vec![make_tool_call("bash")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &[],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict {
                allowed: true,
                would_block: true,
                deny_reason: Some("posture=observe would deny tool:bash:id".into()),
                ..ToolCallVerdict::plain(true)
            }
        })
        .await;
        assert!(decisions[0].allowed && decisions[0].would_block);
        assert_eq!(
            decisions[0].reason.as_deref(),
            Some("posture=observe would deny tool:bash:id")
        );
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict {
                deny_reason: Some("ignored".into()),
                ..ToolCallVerdict::plain(true)
            }
        })
        .await;
        assert!(decisions[0].reason.is_none());
    }

    // Task B: the Gate-2 verdict's shell evaluation lands on the decision on
    // both the allow and the deny path.
    #[tokio::test]
    async fn async_eval_carries_shell_evaluation() {
        let tools = vec![DetectedToolCall {
            arguments: serde_json::json!({ "command": "ls; rm x" }).to_string(),
            ..make_tool_call("bash")
        }];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &[],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        for allow_rm in [false, true] {
            let decisions = evaluate_tool_calls(&tools, &ctx, |_, action, _, args| {
                let tool = action.strip_prefix("tool:").unwrap_or(action).to_string();
                let args = args.to_string();
                async move {
                    let cfg = crate::ShellToolConfig::default();
                    let e = crate::evaluate_shell_call(&cfg, &tool, &args, |a: &str| {
                        if allow_rm || a != "tool:bash:rm" {
                            crate::SubActionCheck::allow()
                        } else {
                            crate::SubActionCheck::default_deny()
                        }
                    });
                    ToolCallVerdict {
                        shell: Some(e.clone()),
                        ..ToolCallVerdict::plain(e.verdict().is_allow())
                    }
                }
            })
            .await;
            assert_eq!(decisions[0].allowed, allow_rm);
            let shell = decisions[0]
                .shell
                .as_ref()
                .expect("shell evaluation carried");
            assert_eq!(shell.sub_actions.len(), 3, "base + ls + rm");
        }
    }

    // MCP-R22-RESOLVE-GAP defect (B) regression on the async path: empty
    // declared_tools must fall through to the policy closure, NOT short-circuit
    // to a Gate-1 deny. The closure here ALLOWS, so the tool must be allowed.
    #[tokio::test]
    async fn async_eval_empty_declared_consults_policy_and_allows() {
        let tools = vec![make_tool_call("search_issues")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &[],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict::plain(true)
        })
        .await;
        assert_eq!(decisions.len(), 1);
        assert!(
            decisions[0].allowed,
            "empty declared_tools is unconstrained — Gate-1 must not deny; \
             the policy closure (allow) decides"
        );
    }

    // Empty declared_tools must still let a policy DENY through — the fence is
    // unconstrained at Gate-1 but Gate-2 (the grant/Cedar closure) still governs.
    #[tokio::test]
    async fn async_eval_empty_declared_policy_deny_still_denies() {
        let tools = vec![make_tool_call("delete_repo")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &[],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict::plain(false)
        })
        .await;
        assert_eq!(decisions.len(), 1);
        assert!(!decisions[0].allowed);
        assert!(
            decisions[0]
                .reason
                .as_ref()
                .unwrap()
                .contains("not authorized"),
            "deny must come from the policy closure, not the declared_tools fence"
        );
    }

    #[tokio::test]
    async fn async_eval_not_declared_skips_policy() {
        let tools = vec![make_tool_call("delete_db")];
        let ctx = EvalContext {
            agent_id: "agent-1",
            session_id: "sess-1",
            tenant_id: "tenant-1",
            declared_tools: &["get_weather".into()],
            trust_level: "medium",
            posture: GovernancePosture::Inherit,
        };
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| {
            // This closure should never be called because declared_tools gate fails first
            async { ToolCallVerdict::plain(true) }
        })
        .await;
        assert!(!decisions[0].allowed);
        assert!(decisions[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("declared_tools"));
    }

    // ─── GOVERNED-CAPABILITY-LIFECYCLE Phase A: posture-aware fence ─────────
    //
    // The R22 plane mirrors the PDP fence semantics. The absolute requirement:
    // posture=Inherit is byte-for-byte the legacy behavior.

    fn ctx_with(declared: &[String], posture: GovernancePosture) -> EvalContext<'_> {
        EvalContext {
            agent_id: "agent-r22",
            session_id: "sess-r22",
            tenant_id: "tenant-r22",
            declared_tools: declared,
            trust_level: "medium",
            posture,
        }
    }

    #[test]
    fn posture_inherit_empty_declared_is_unconstrained() {
        let declared: Vec<String> = vec![];
        let ctx = ctx_with(&declared, GovernancePosture::Inherit);
        let tools = vec![make_tool_call("anything")];
        let d = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(d[0].allowed, "inherit + empty = unconstrained");
        assert!(!d[0].would_block);
    }

    #[test]
    fn posture_inherit_nonempty_blocks_undeclared() {
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Inherit);
        let tools = vec![make_tool_call("delete_db")];
        let d = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(!d[0].allowed, "inherit + non-empty fence blocks undeclared");
        assert!(!d[0].would_block, "a hard block is not a would_block");
    }

    #[test]
    fn posture_observe_undeclared_allows_with_would_block_even_when_nonempty() {
        // The key learning-mode property: even with a NON-EMPTY declared set,
        // an undeclared tool is allowed through with would_block=true.
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Observe);
        let tools = vec![make_tool_call("delete_db")];
        let d = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(d[0].allowed, "observe must never block");
        assert!(d[0].would_block, "observe surfaces the would-deny signal");
    }

    #[test]
    fn posture_observe_declared_allows_no_would_block() {
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Observe);
        let tools = vec![make_tool_call("get_weather")];
        let d = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(d[0].allowed);
        assert!(!d[0].would_block);
    }

    #[test]
    fn posture_enforce_blocks_undeclared() {
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Enforce);
        let tools = vec![make_tool_call("delete_db")];
        let d = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(!d[0].allowed, "enforce blocks undeclared");
    }

    #[test]
    fn posture_enforce_empty_declared_denies_all() {
        // Default-deny core: enforce + EMPTY declared = deny ALL tools (the
        // empty list is NOT treated as unconstrained here).
        let declared: Vec<String> = vec![];
        let ctx = ctx_with(&declared, GovernancePosture::Enforce);
        let tools = vec![make_tool_call("anything")];
        let d = evaluate_tool_calls_simple(&tools, &ctx);
        assert!(
            !d[0].allowed,
            "enforce + empty declared must deny ALL tools (not unconstrained)"
        );
    }

    #[tokio::test]
    async fn posture_observe_would_block_still_consults_gate2_policy() {
        // Observe allows past Gate-1 (would_block) but the Gate-2 policy closure
        // STILL governs — a policy deny must win even in learning mode.
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Observe);
        let tools = vec![make_tool_call("delete_db")];
        let d = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict::plain(false)
        })
        .await;
        assert!(
            !d[0].allowed,
            "Gate-2 policy deny still applies under observe"
        );
        assert!(
            d[0].would_block,
            "the Gate-1 would-block signal is preserved onto the Gate-2 deny"
        );
    }

    #[tokio::test]
    async fn posture_enforce_undeclared_short_circuits_before_gate2() {
        // Enforce hard-blocks at Gate-1 — the policy closure is never consulted.
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Enforce);
        let tools = vec![make_tool_call("delete_db")];
        let d = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            panic!("Gate-2 must not run on a Gate-1 hard block")
        })
        .await;
        assert!(!d[0].allowed);
        assert!(d[0].reason.as_ref().unwrap().contains("declared_tools"));
    }

    // ─── R-MCP-1: declared_tools (Gate-1) and the MCP grant-fence (Gate-2) ──
    // are INDEPENDENT fences and must not collide. The bug: with a non-empty
    // `declared_tools` + Enforce, an MCP wire-name was hard-blocked by Gate-1
    // ("not in declared_tools") before the MCP grant-fence (Gate-2) ever ran,
    // wrongly blocking a GRANTED MCP tool. After the fix an MCP-marked tool
    // SKIPS Gate-1 and is governed solely by Gate-2.

    #[test]
    fn is_mcp_marker_matches_both_wire_shapes() {
        // LobeChat LLM-plane: <ident>____<tool>____mcp
        assert!(is_mcp_marker("agentum-fs____read_file____mcp"));
        // SDK: <tool>_mcp_<server>
        assert!(is_mcp_marker("read_file_mcp_filesystem"));
        // Non-MCP plain tools are NOT markers.
        assert!(!is_mcp_marker("get_weather"));
        assert!(!is_mcp_marker("calc"));
        // Degenerate / empty components are not valid markers.
        assert!(!is_mcp_marker("____mcp"));
        assert!(!is_mcp_marker("agentum-fs________mcp"));
    }

    // The exact scenario that exposed the bug (all four in ONE agent config):
    // declared_tools=["get_weather"] + posture=Enforce + MCP grant fs→[read_file].
    //   - get_weather (declared, non-MCP)     → ALLOWED via Gate-1
    //   - calc        (undeclared, non-MCP)   → BLOCKED by Gate-1 (declared_tools)
    //   - read_file   (MCP, granted)          → ALLOWED via Gate-2 (grant)
    //   - write_file  (MCP, ungranted)        → BLOCKED by Gate-2 with canonical
    //                                            resource/server_id attribution
    #[tokio::test]
    async fn mcp_fence_independent_of_declared_tools_enforce_intersection() {
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Enforce);
        let tools = vec![
            make_tool_call("get_weather"),
            make_tool_call("calc"),
            make_tool_call("agentum-fs____read_file____mcp"),
            make_tool_call("agentum-fs____write_file____mcp"),
        ];

        // Gate-2 closure emulating the R22 `tool_call_allowed` MCP grant-fence:
        // grant fs → [read_file]. Non-MCP tools are permit-all at Gate-2 (a
        // permissive Cedar policy) so Gate-1 alone governs them.
        const SERVER_ID: &str = "209306f7";
        let decisions = evaluate_tool_calls(&tools, &ctx, |_agent, action, _tenant, _args| {
            // Compute the verdict synchronously (no borrow held across the await).
            let name = action.strip_prefix("tool:").unwrap_or(action).to_string();
            let verdict = {
                // Mirror `parse_mcp_tool_name` for the `____mcp` shape.
                if let Some(stripped) = name.strip_suffix("____mcp") {
                    let mut it = stripped.splitn(2, "____");
                    match (it.next(), it.next()) {
                        (Some(_ident), Some(tool)) => ToolCallVerdict {
                            // fs server is granted; only read_file is in allowed_tools.
                            allowed: tool == "read_file",
                            would_block: false,
                            resource: Some(format!("mcp/{SERVER_ID}/{tool}")),
                            server_id: Some(SERVER_ID.to_string()),
                            deny_reason: None,
                            shell: None,
                        },
                        _ => ToolCallVerdict::plain(true),
                    }
                } else {
                    // Non-MCP: permit-all Cedar (grant/declared already decided).
                    ToolCallVerdict::plain(true)
                }
            };
            async move { verdict }
        })
        .await;

        assert_eq!(decisions.len(), 4);

        // get_weather: declared + non-MCP → allowed via Gate-1.
        assert!(
            decisions[0].allowed,
            "declared non-MCP tool must be allowed"
        );
        assert!(decisions[0].resource.is_none());

        // calc: undeclared + non-MCP → blocked by Gate-1 (declared_tools).
        assert!(
            !decisions[1].allowed,
            "undeclared non-MCP tool must be blocked by declared_tools"
        );
        assert!(
            decisions[1]
                .reason
                .as_ref()
                .unwrap()
                .contains("declared_tools"),
            "non-MCP block must be attributed to declared_tools"
        );

        // read_file (MCP, granted): allowed via Gate-2 despite NOT being in
        // declared_tools — the MCP grant is the fence, not declared_tools.
        assert!(
            decisions[2].allowed,
            "granted MCP tool must be allowed even though it is not in declared_tools"
        );
        assert_eq!(
            decisions[2].resource.as_deref(),
            Some("mcp/209306f7/read_file"),
            "granted MCP tool carries canonical resource attribution"
        );
        assert_eq!(decisions[2].server_id.as_deref(), Some(SERVER_ID));

        // write_file (MCP, ungranted): blocked by Gate-2 WITH canonical
        // resource/server_id (F-MCP-2) — NOT the empty "not in declared_tools".
        assert!(
            !decisions[3].allowed,
            "ungranted MCP tool must be blocked by the grant-fence"
        );
        assert_eq!(
            decisions[3].resource.as_deref(),
            Some("mcp/209306f7/write_file"),
            "F-MCP-2: an MCP block must carry the canonical resource, not empty"
        );
        assert_eq!(decisions[3].server_id.as_deref(), Some(SERVER_ID));
        assert!(
            !decisions[3]
                .reason
                .as_ref()
                .unwrap()
                .contains("declared_tools"),
            "F-MCP-2: an MCP block must NOT be mislabeled 'not in declared_tools'"
        );
    }

    // An MCP-marked tool must never be short-circuited at Gate-1 even under
    // Enforce with a non-empty declared set — the Gate-2 closure must run.
    #[tokio::test]
    async fn mcp_marked_tool_reaches_gate2_under_enforce() {
        let declared = vec!["get_weather".to_string()];
        let ctx = ctx_with(&declared, GovernancePosture::Enforce);
        let tools = vec![make_tool_call("agentum-fs____read_file____mcp")];
        // The closure returns a resolved MCP resource — it can only appear on the
        // decision if Gate-2 actually ran (Gate-1 would have hard-blocked with an
        // empty resource under Enforce).
        let decisions = evaluate_tool_calls(&tools, &ctx, |_, _, _, _| async {
            ToolCallVerdict {
                allowed: true,
                would_block: false,
                resource: Some("mcp/sid/read_file".to_string()),
                server_id: Some("sid".to_string()),
                deny_reason: None,
                shell: None,
            }
        })
        .await;
        assert!(
            decisions[0].resource.is_some(),
            "Gate-2 must run for an MCP-marked tool"
        );
        assert!(decisions[0].allowed);
    }
}
