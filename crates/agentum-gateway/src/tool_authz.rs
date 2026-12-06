//! Response-side tool-call authorization on the cloud gateway (R23 §7).
//!
//! **Code describes, policy decides.** Every tool call an LLM response asks
//! for is described by `agentum_llm_filter::describe::tool_call` (the same
//! describer every plane uses) and each of its requests is put to Cedar
//! with the complete context v3: the projected, masked `arguments`, the
//! `descriptor`, the `mcp` identity (resolved through the agent's MCP
//! directory, [`crate::mcp_directory`]), the session's `user` and, for a
//! shell tool, one request per program the command runs.
//!
//! # Which requests decide
//!
//! | Request | Decides how |
//! |---|---|
//! | base `tool:<name>` | as before R23: the call goes ahead only on an Allow |
//! | program `tool:<shell>:<bin>…` and `tool:<shell>:@unanalyzable` | **forbid-only**: the call is stripped only when a `forbid` produced the deny (`!is_default_deny()`) |
//!
//! Forbid-only keeps every existing cloud policy working: such a policy
//! permits `tool:bash` and has no permit for `tool:bash:kubectl:get`, so a
//! full evaluation of the program request would deny every shell call.
//! Program requests are switched off with `AGENTUM_PROGRAM_FACTS=off`
//! ([`PROGRAM_FACTS_ENV`]): only the base request is evaluated then.
//!
//! # No decision cache
//!
//! The context carries the arguments, so a cache keyed on it gets a new
//! entry for almost every call, and the engine's decision cache is never
//! evicted: an LLM could grow it without bound. Tool-call requests are
//! therefore evaluated uncached (`PolicyEngine::evaluate_with_context`,
//! synchronous), which also means one call's decision can never serve
//! another call's arguments.
//!
//! # MCP directory
//!
//! With the directory, `mcp__github__delete_repo` is the registered
//! `tool:mcp:github:delete_repo` and a canonical rule acts on it. When the
//! directory could not be loaded (and none was loaded before), a call whose
//! name is an MCP wire name is denied: its identity cannot be resolved,
//! and resolving it as unregistered would let a canonical `forbid` miss.
//!
//! Every path fails closed: a call with no request at all is a deny.

use std::collections::BTreeMap;
use std::sync::Arc;

use agentum_authz::{
    mix_context_fingerprint, AgentCedarContext, AuthzDecision, AuthzRequest, Outcome, PolicyEngine,
};
use agentum_llm_filter::describe::{self, DescribedRequest};
use agentum_llm_filter::{ShellRequestKind, StreamingCedarCheck, ToolCallVerdict};
use agentum_policy_model::action::parse_mcp_wire_name;
use agentum_policy_model::context::{CallMeta, Plane};
use agentum_policy_model::descriptor::DescriptorSet;
use agentum_policy_model::mcp::McpDirectory;

/// Kill switch for program requests on the cloud planes: `off` (or
/// `false` / `0`) evaluates the base request only.
pub const PROGRAM_FACTS_ENV: &str = "AGENTUM_PROGRAM_FACTS";

/// Are program requests evaluated ([`PROGRAM_FACTS_ENV`] is not `off`)?
pub fn program_facts_from_env() -> bool {
    match std::env::var(PROGRAM_FACTS_ENV) {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "false" | "0"
        ),
        Err(_) => true,
    }
}

/// The context hash of one request: the context digest (which covers the
/// arguments) mixed with the agent-context fingerprint. Carried on the
/// request for the engine's bookkeeping; tool-call requests are not cached.
pub fn context_cache_hash(context_digest: u64, agent_ctx_fingerprint: u64) -> u64 {
    mix_context_fingerprint(context_digest, agent_ctx_fingerprint)
}

/// The Gate-2 check of the non-streaming filter: the evaluator hands it
/// `(agent_id, action "tool:<name>", tenant_id, arguments_json)`.
pub type NonStreamingGate =
    Box<dyn Fn(&str, &str, &str, &str) -> std::future::Ready<ToolCallVerdict> + Send + Sync>;

/// Authorizes the tool calls of one LLM response for one agent.
///
/// Built once per response (the agent context does not change mid-response)
/// and shared by the non-streaming filter and the SSE / Bedrock stream
/// trackers, so the three paths decide identically.
pub struct GatewayToolAuthz {
    policy: Arc<PolicyEngine>,
    agent_ctx: Arc<AgentCedarContext>,
    agent_ctx_fp: u64,
    tenant_id: String,
    agent_id: String,
    session_id: String,
    trust_level: String,
    user: Option<serde_json::Value>,
    /// `None` = the directory could not be loaded (see the module docs).
    mcp_directory: Option<Arc<McpDirectory>>,
    program_facts: bool,
}

impl GatewayToolAuthz {
    /// An authorizer for `agent_id`'s tool calls, with an empty MCP
    /// directory and no user. Program requests follow
    /// [`program_facts_from_env`].
    pub fn new(
        policy: Arc<PolicyEngine>,
        agent_ctx: AgentCedarContext,
        tenant_id: &str,
        agent_id: &str,
        session_id: &str,
        trust_level: &str,
    ) -> Self {
        let agent_ctx_fp = agent_ctx.fingerprint();
        Self {
            policy,
            agent_ctx: Arc::new(agent_ctx),
            agent_ctx_fp,
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            session_id: session_id.to_string(),
            trust_level: trust_level.to_string(),
            user: None,
            mcp_directory: Some(Arc::new(McpDirectory::new())),
            program_facts: program_facts_from_env(),
        }
    }

    /// Evaluate program requests (`true`) or the base request only.
    #[must_use]
    pub fn with_program_facts(mut self, on: bool) -> Self {
        self.program_facts = on;
        self
    }

    /// The agent's MCP directory; `None` when it could not be loaded.
    #[must_use]
    pub fn with_mcp_directory(mut self, dir: Option<Arc<McpDirectory>>) -> Self {
        self.mcp_directory = dir;
        self
    }

    /// The session's user record (`{id, email, trust, attributes}`), as the
    /// HTTP request of the same session sends it in `context.user`.
    #[must_use]
    pub fn with_user(mut self, user: Option<serde_json::Value>) -> Self {
        self.user = user;
        self
    }

    /// The Gate-2 check of the stream trackers (SSE and Bedrock).
    pub fn streaming_check(self: &Arc<Self>) -> StreamingCedarCheck {
        let authz = Arc::clone(self);
        Arc::new(move |tool_name: &str, arguments_json: &str| {
            authz.check(tool_name, arguments_json)
        })
    }

    /// The Gate-2 check of the non-streaming filter (see
    /// [`NonStreamingGate`]).
    pub fn non_streaming_gate(self: &Arc<Self>) -> NonStreamingGate {
        let authz = Arc::clone(self);
        Box::new(move |_agent_id, action, _tenant_id, arguments_json| {
            std::future::ready(authz.check_action(action, arguments_json))
        })
    }

    /// The check of the non-streaming filter. The evaluator hands it the
    /// action `tool:<name>`.
    pub fn check_action(&self, action: &str, arguments_json: &str) -> ToolCallVerdict {
        self.check(
            action.strip_prefix("tool:").unwrap_or(action),
            arguments_json,
        )
    }

    /// Authorize one tool call: every request of the call must pass (see
    /// the module docs).
    pub fn check(&self, tool_name: &str, arguments_json: &str) -> ToolCallVerdict {
        let dir: &McpDirectory = match &self.mcp_directory {
            Some(dir) => dir,
            None if parse_mcp_wire_name(tool_name).is_some() => {
                return deny(Some(format!(
                    "MCP directory unavailable; cannot resolve {tool_name}"
                )));
            }
            None => McpDirectory::empty(),
        };
        let meta = CallMeta {
            session_id: &self.session_id,
            trust_level: &self.trust_level,
            session_active: true,
            user: self.user.as_ref(),
            ..CallMeta::default()
        };
        let described = describe::tool_call(
            DescriptorSet::builtin(),
            dir,
            Plane::Gateway,
            tool_name,
            arguments_json,
            &meta,
        );
        if described.requests.is_empty() {
            return deny(Some(format!(
                "tool call could not be described: {tool_name}"
            )));
        }
        for req in &described.requests {
            let is_base = req.kind == ShellRequestKind::Base;
            if !is_base && !self.program_facts {
                continue;
            }
            let d = self.decide(req);
            let denied = if is_base {
                d.outcome != Outcome::Allow
            } else {
                d.outcome == Outcome::Deny && !d.is_default_deny()
            };
            if denied {
                let reason = (!is_base).then(|| format!("{} denied by policy", req.action));
                return deny(reason);
            }
        }
        ToolCallVerdict::plain(true)
    }

    /// The decision for one request: a fresh, synchronous Cedar evaluation
    /// (no cache: see the module docs).
    fn decide(&self, req: &DescribedRequest) -> AuthzDecision {
        let authz_req = AuthzRequest {
            tenant_id: &self.tenant_id,
            agent_id: &self.agent_id,
            action: &req.action,
            resource: "*",
            context: req.context.value.clone(),
            context_hash: context_cache_hash(req.context.digest, self.agent_ctx_fp),
            // The response filters have no dimension resolver.
            dimensions: BTreeMap::new(),
        };
        self.policy
            .evaluate_with_context(&authz_req, Some(&self.agent_ctx))
    }
}

fn deny(reason: Option<String>) -> ToolCallVerdict {
    let mut verdict = ToolCallVerdict::plain(false);
    verdict.deny_reason = reason;
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_authz::{MemoryPolicyStore, PolicyPutRequest, PolicyStore};

    const TENANT: &str = "00000000-0000-0000-0000-0000000000aa";
    const AGENT: &str = "11111111-1111-1111-1111-111111111111";

    async fn engine(cedar: &str) -> Arc<PolicyEngine> {
        let store = Arc::new(MemoryPolicyStore::new());
        store
            .put_policy(PolicyPutRequest {
                tenant_id: TENANT.to_string(),
                agent_id: AGENT.to_string(),
                cedar_source: cedar.to_string(),
                author_mode: "operator".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("put_policy");
        let policy = Arc::new(PolicyEngine::new(store).await.expect("engine"));
        policy.reload_tenant(TENANT).await.expect("reload_tenant");
        policy
    }

    fn authz(policy: &Arc<PolicyEngine>) -> Arc<GatewayToolAuthz> {
        Arc::new(
            GatewayToolAuthz::new(
                Arc::clone(policy),
                AgentCedarContext::empty(),
                TENANT,
                AGENT,
                "sess-1",
                "medium",
            )
            .with_program_facts(true),
        )
    }

    /// An Anthropic SSE response with one `tool_use` block whose
    /// arguments are `input_json`.
    fn anthropic_sse(tool: &str, input_json: &str) -> String {
        let partial = serde_json::to_string(input_json).expect("json string");
        format!(
            "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"msg_1\",\"role\":\"assistant\",\"content\":[]}}}}\n\n\
             event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"{tool}\",\"input\":{{}}}}}}\n\n\
             event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
             event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
        )
    }

    /// Run one SSE response through a tracker with `check` as Gate 2;
    /// `true` = the tool call survived.
    fn stream_keeps(check: StreamingCedarCheck, sse: &str) -> bool {
        let declared: Vec<String> = Vec::new();
        let ctx = agentum_llm_filter::EvalContext {
            agent_id: AGENT,
            session_id: "sess-1",
            tenant_id: TENANT,
            declared_tools: &declared,
            trust_level: "medium",
            posture: agentum_llm_filter::GovernancePosture::Inherit,
        };
        let mut tracker = agentum_llm_filter::StreamingToolCallTracker::new(
            agentum_llm_filter::LlmProvider::Anthropic,
        )
        .with_cedar_check(check);
        let mut parser = agentum_llm_filter::SseParser::new();
        for (event, raw) in parser.feed(sse.as_bytes()) {
            tracker.feed_event(&event, &raw, &ctx);
        }
        assert_eq!(tracker.completed.len(), 1, "one tool call completed");
        tracker.completed[0].allowed
    }

    const URL_RULES: &str = r#"
        permit (principal, action, resource);
        forbid (principal, action == Agentum::Action::"tool:web_fetch", resource)
        when { context.arguments has url && context.arguments.url like "*evil*" };
    "#;

    /// R23 §7: the tool-call arguments reach Cedar on the non-streaming
    /// path and on the stream trackers (the SSE and the Bedrock wrapper
    /// share one check). Before R23 the context was `{}` and the rule
    /// above could never match: the evil call was kept.
    #[tokio::test]
    async fn gateway_tool_call_arguments_reach_cedar() {
        let policy = engine(URL_RULES).await;
        let authz = authz(&policy);
        let evil = r#"{"url":"https://evil.example/x"}"#;
        let good = r#"{"url":"https://docs.example/x"}"#;

        // Non-streaming: the evaluator hands the closure `tool:<name>`.
        assert!(!authz.check_action("tool:web_fetch", evil).allowed);
        assert!(authz.check_action("tool:web_fetch", good).allowed);

        // Streaming: the assembled arguments reach the same check.
        assert!(!stream_keeps(
            authz.streaming_check(),
            &anthropic_sse("web_fetch", evil)
        ));
        assert!(stream_keeps(
            authz.streaming_check(),
            &anthropic_sse("web_fetch", good)
        ));
    }

    /// The decision cache never serves one call's decision to a call of
    /// the same tool with other arguments, in either order.
    #[tokio::test]
    async fn gateway_decision_cache_separates_arguments() {
        let policy = engine(URL_RULES).await;
        let authz = authz(&policy);
        let evil = r#"{"url":"https://evil.example/x"}"#;
        let good = r#"{"url":"https://docs.example/x"}"#;
        for _ in 0..2 {
            assert!(authz.check("web_fetch", good).allowed);
            assert!(!authz.check("web_fetch", evil).allowed);
        }
        let policy = engine(URL_RULES).await;
        let authz = self::authz(&policy);
        for _ in 0..2 {
            assert!(!authz.check("web_fetch", evil).allowed);
            assert!(authz.check("web_fetch", good).allowed);
        }
    }

    /// Forbid-only program mode: a policy that permits `tool:bash` and
    /// has no permit for `tool:bash:kubectl:get` keeps allowing the call.
    #[tokio::test]
    async fn gateway_existing_tool_permit_still_allows_bash() {
        let policy =
            engine(r#"permit (principal, action == Agentum::Action::"tool:bash", resource);"#)
                .await;
        let authz = authz(&policy);
        let verdict = authz.check("bash", r#"{"command":"kubectl get pods -n web"}"#);
        assert!(verdict.allowed, "{:?}", verdict.deny_reason);
        // A command that cannot be analysed is a default deny too: allowed.
        assert!(authz.check("bash", r#"{"command":"eval \"$X\""}"#).allowed);
        // The base request still decides: another tool is not permitted.
        assert!(!authz.check("Write", r#"{"file_path":"/tmp/x"}"#).allowed);
    }

    /// A `forbid` on a program request strips the shell call; the kill
    /// switch evaluates the base request only.
    #[tokio::test]
    async fn gateway_program_forbid_denies() {
        let policy = engine(
            r#"
            permit (principal, action == Agentum::Action::"tool:bash", resource);
            forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
            when { context.verb == "delete" };
            "#,
        )
        .await;
        let authz = authz(&policy);
        let verdict = authz.check(
            "bash",
            r#"{"command":"kubectl get ns && kubectl delete ns web"}"#,
        );
        assert!(!verdict.allowed);
        assert_eq!(
            verdict.deny_reason.as_deref(),
            Some("tool:bash:kubectl:delete denied by policy")
        );
        assert!(
            authz
                .check("bash", r#"{"command":"kubectl get ns"}"#)
                .allowed
        );

        let off = Arc::new(
            GatewayToolAuthz::new(
                Arc::clone(&policy),
                AgentCedarContext::empty(),
                TENANT,
                AGENT,
                "sess-1",
                "medium",
            )
            .with_program_facts(false),
        );
        assert!(
            off.check("bash", r#"{"command":"kubectl delete ns web"}"#)
                .allowed
        );
    }

    /// R23 §8: a device `blocked_tools` entry is a Cedar rule now (the form
    /// the Gate-3 converter emits), enforced on the response side. The
    /// request is no longer stripped of the tool's schema.
    #[tokio::test]
    async fn gateway_blocked_tool_enforced_by_cedar_not_request_strip() {
        let policy = engine(&format!(
            r#"
            permit (principal, action, resource);
            forbid (principal == Agentum::Agent::"{AGENT}", action in [Agentum::Action::"tool:Write"], resource);
            "#
        ))
        .await;
        let authz = authz(&policy);
        let write = r#"{"file_path":"/etc/hosts","content":"x"}"#;
        assert!(!authz.check_action("tool:Write", write).allowed);
        assert!(!stream_keeps(
            authz.streaming_check(),
            &anthropic_sse("Write", write)
        ));
        assert!(authz.check("Read", r#"{"file_path":"/etc/hosts"}"#).allowed);
    }

    /// The context a tool call is evaluated with is context v3 for the
    /// gateway plane, with the projected arguments.
    #[test]
    fn gateway_tool_context_is_v3_with_arguments() {
        let meta = CallMeta {
            session_id: "sess-1",
            trust_level: "medium",
            session_active: true,
            ..CallMeta::default()
        };
        let described = describe::tool_call(
            DescriptorSet::builtin(),
            McpDirectory::empty(),
            Plane::Gateway,
            "web_fetch",
            r#"{"url":"https://docs.example/x"}"#,
            &meta,
        );
        let base = &described.requests[0].context.value;
        assert_eq!(base["v"], 3);
        assert_eq!(base["plane"], "gateway");
        assert_eq!(base["tool"], "web_fetch");
        assert_eq!(base["arguments"]["url"], "https://docs.example/x");
        assert_eq!(base["session_id"], "sess-1");
        assert_eq!(base["trust_level"], "medium");
        assert_eq!(base["session_active"], true);
    }

    /// Tool-call requests are evaluated uncached: distinct arguments (and
    /// every program request of a shell call) add NOTHING to the engine's
    /// decision cache, which is never evicted. Before the fix every call
    /// added at least one entry (`cache_len` grew by >= 300 here).
    #[tokio::test]
    async fn gateway_tool_calls_do_not_grow_the_decision_cache() {
        let policy = engine(URL_RULES).await;
        let authz = authz(&policy);
        let before = policy.cache_len();
        for i in 0..100 {
            let _ = authz.check(
                "web_fetch",
                &format!(r#"{{"url":"https://x.example/{i}"}}"#),
            );
            let _ = authz.check(
                "bash",
                &format!(r#"{{"command":"kubectl get pods -n ns{i} && ls /tmp/{i}"}}"#),
            );
        }
        assert_eq!(policy.cache_len(), before, "tool calls must not be cached");
    }

    const GITHUB_FORBID: &str = r#"
        permit (principal, action, resource);
        forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource);
    "#;

    fn github_directory() -> Arc<McpDirectory> {
        Arc::new(crate::mcp_directory::build_directory(
            &[crate::mcp_directory::RegisteredServer {
                server_id: "srv-gh".to_string(),
                name: "github".to_string(),
                url: "https://mcp.github.example/mcp".to_string(),
            }],
            &[],
            &[],
        ))
    }

    /// R23 D2: a rule written with the canonical MCP id acts on the cloud
    /// gateway's tool path once the agent's directory is given. Without it
    /// (the authorizer before the fix: `McpDirectory::empty()`), the call
    /// resolves to the unregistered `~github` and the forbid never fires.
    #[tokio::test]
    async fn gateway_canonical_mcp_forbid_denies_with_the_directory() {
        let policy = engine(GITHUB_FORBID).await;
        let call = r#"{"repo":"acme/prod"}"#;

        let with_dir = Arc::new(
            GatewayToolAuthz::new(
                Arc::clone(&policy),
                AgentCedarContext::empty(),
                TENANT,
                AGENT,
                "sess-1",
                "medium",
            )
            .with_mcp_directory(Some(github_directory())),
        );
        assert!(!with_dir.check("mcp__github__delete_repo", call).allowed);
        assert!(
            !with_dir
                .check_action("tool:mcp__github__delete_repo", call)
                .allowed
        );
        assert!(with_dir.check("Read", r#"{"file_path":"/tmp/x"}"#).allowed);

        // The pre-fix authorizer: no directory, the forbid misses.
        let empty = authz(&policy);
        assert!(empty.check("mcp__github__delete_repo", call).allowed);
    }

    /// A directory that could not be loaded fails closed for calls named
    /// as MCP calls, and leaves ordinary tools to the policy.
    #[tokio::test]
    async fn gateway_unavailable_mcp_directory_denies_mcp_named_calls() {
        let policy = engine("permit (principal, action, resource);").await;
        let authz = GatewayToolAuthz::new(
            Arc::clone(&policy),
            AgentCedarContext::empty(),
            TENANT,
            AGENT,
            "sess-1",
            "medium",
        )
        .with_mcp_directory(None);
        let v = authz.check("mcp__github__delete_repo", "{}");
        assert!(!v.allowed);
        assert!(v
            .deny_reason
            .as_deref()
            .is_some_and(|r| r.contains("MCP directory unavailable")));
        assert!(authz.check("Read", r#"{"file_path":"/tmp/x"}"#).allowed);
    }

    /// D3: a tool call carries the session's `context.user`, as the HTTP
    /// request of the same session does, so a user-guarded rule acts on
    /// LLM tool calls through the cloud gateway too. Before the fix the
    /// tool-call context had no `user` and the forbid never fired.
    #[tokio::test]
    async fn gateway_tool_call_context_has_the_session_user() {
        let policy = engine(
            r#"
            permit (principal, action, resource);
            forbid (principal, action == Agentum::Action::"tool:Write", resource)
            when { context has user && context.user.trust == "low" };
            "#,
        )
        .await;
        let user = |trust: &str| {
            serde_json::json!({
                "id": "u-1",
                "email": "u@example.com",
                "trust": trust,
                "attributes": {},
            })
        };
        let build = |u: Option<serde_json::Value>| {
            GatewayToolAuthz::new(
                Arc::clone(&policy),
                AgentCedarContext::empty(),
                TENANT,
                AGENT,
                "sess-1",
                "medium",
            )
            .with_user(u)
        };
        let write = r#"{"file_path":"/tmp/x","content":"x"}"#;
        assert!(!build(Some(user("low"))).check("Write", write).allowed);
        assert!(build(Some(user("high"))).check("Write", write).allowed);
        assert!(build(None).check("Write", write).allowed);
    }

    // ── The filter entry points proxy.rs calls ──────────────────────────
    //
    // proxy.rs hands `non_streaming_gate()` to
    // `body_filter::filter_non_streaming_body` and `streaming_check()` to
    // `filter_sse_stream` / `filter_bedrock_event_stream` unchanged; these
    // tests drive the same body-filter functions with the same gates.

    struct FilterCtx {
        local_ca: agentum_local_ca::LocalCa,
        extras: agentum_llm_domains::LlmDomainExtras,
        decisions: std::sync::Mutex<Vec<(String, bool)>>,
    }

    impl FilterCtx {
        fn new() -> Self {
            Self {
                local_ca: agentum_local_ca::LocalCa::generate().expect("test CA"),
                extras: agentum_llm_domains::LlmDomainExtras::default(),
                decisions: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn decisions(&self) -> Vec<(String, bool)> {
            self.decisions.lock().expect("lock").clone()
        }
    }

    impl agentum_mitm_core::MitmContext for FilterCtx {
        fn local_ca(&self) -> &agentum_local_ca::LocalCa {
            &self.local_ca
        }
        fn llm_domain_extras(&self) -> &agentum_llm_domains::LlmDomainExtras {
            &self.extras
        }
        fn gateway_mode(&self) -> agentum_mitm_core::GatewayMode {
            agentum_mitm_core::GatewayMode::Enforce
        }
        fn device_tool_policy(
            &self,
        ) -> Option<&agentum_core::models::device_policy::DeviceToolPolicy> {
            None
        }
        fn emit_tool_call_observed(&self, _: &agentum_mitm_core::ToolCallObserved<'_>) {}
        fn emit_tool_call_decision(&self, d: &agentum_mitm_core::ToolCallDecisionEvent<'_>) {
            self.decisions
                .lock()
                .expect("lock")
                .push((d.tool_name.to_string(), d.allowed));
        }
    }

    fn anthropic_body(tool: &str, input_json: &str) -> Vec<u8> {
        let input: serde_json::Value = serde_json::from_str(input_json).expect("json");
        serde_json::to_vec(&serde_json::json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-3",
            "stop_reason": "tool_use",
            "content": [
                { "type": "tool_use", "id": "toolu_1", "name": tool, "input": input }
            ]
        }))
        .expect("json")
    }

    async fn non_streaming_allowed(authz: &Arc<GatewayToolAuthz>, tool: &str, args: &str) -> bool {
        let ctx = FilterCtx::new();
        let mut out: Vec<u8> = Vec::new();
        agentum_mitm_core::body_filter::filter_non_streaming_body(
            agentum_llm_filter::LlmProvider::Anthropic,
            &anthropic_body(tool, args),
            &[],
            &mut out,
            AGENT,
            "sess-1",
            TENANT,
            &[],
            "medium",
            &ctx,
            "api.anthropic.com",
            authz.non_streaming_gate(),
            None,
        )
        .await
        .expect("filter ran");
        let d = ctx.decisions();
        assert_eq!(d.len(), 1, "one decision: {d:?}");
        d[0].1
    }

    async fn sse_allowed(authz: &Arc<GatewayToolAuthz>, tool: &str, args: &str) -> bool {
        let ctx = FilterCtx::new();
        let mut upstream = std::io::Cursor::new(anthropic_sse(tool, args).into_bytes());
        let mut client: Vec<u8> = Vec::new();
        agentum_mitm_core::body_filter::filter_sse_stream(
            &mut upstream,
            &mut client,
            agentum_llm_filter::LlmProvider::Anthropic,
            AGENT,
            "sess-1",
            TENANT,
            &[],
            "medium",
            &ctx,
            "api.anthropic.com",
            false,
            true,
            Some(authz.streaming_check()),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("stream completes");
        let d = ctx.decisions();
        assert_eq!(d.len(), 1, "one decision: {d:?}");
        d[0].1
    }

    /// The arguments reach Cedar through the body-filter functions proxy.rs
    /// calls, with the gates proxy.rs passes (non-streaming and SSE).
    #[tokio::test]
    async fn gateway_filter_entry_points_pass_arguments_to_cedar() {
        let policy = engine(URL_RULES).await;
        let authz = authz(&policy);
        let evil = r#"{"url":"https://evil.example/x"}"#;
        let good = r#"{"url":"https://docs.example/x"}"#;
        assert!(!non_streaming_allowed(&authz, "web_fetch", evil).await);
        assert!(non_streaming_allowed(&authz, "web_fetch", good).await);
        assert!(!sse_allowed(&authz, "web_fetch", evil).await);
        assert!(sse_allowed(&authz, "web_fetch", good).await);
    }

    /// R23 §8.1: the request-side tool-schema strip is gone from the
    /// gateway: no request path filters `tools` by the device lists any
    /// more (the `blocked_tools` rule above acts on the response only).
    #[test]
    fn gateway_request_path_has_no_tool_strip() {
        for (file, src) in [
            ("proxy.rs", include_str!("proxy.rs")),
            ("enforcer.rs", include_str!("enforcer.rs")),
            ("mitm_impl.rs", include_str!("mitm_impl.rs")),
            ("tool_filter.rs", include_str!("tool_filter.rs")),
        ] {
            for needle in [
                "filter_request_tools(",
                "is_tool_allowed(",
                ".blocked_tools",
            ] {
                assert!(!src.contains(needle), "{file} still calls {needle}");
            }
        }
    }
}
