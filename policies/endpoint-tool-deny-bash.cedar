// Endpoint-plane demo policy
//
// Cedar `forbid` against the `tool:Bash` action that the
// shield-proxy emits when an LLM response contains a tool_use
// targeting Anthropic's `Bash` tool.
//
// The action string is built by `agentum_llm_filter::evaluator`
// as `format!("tool:{}", tc.name)`, and the local PDP wraps it
// as `Agentum::Action::"tool:<Name>"` before Cedar evaluation
// (`crates/agentum-pdp/src/engine.rs:312`). Casing is exact —
// Anthropic's tool is `Bash`, not `bash`.
//
// Principal is left unconstrained so this policy applies to any
// agent on the endpoint, regardless of `AGENTUM__AGENT_ID`.
// Resource is left unconstrained because the endpoint PDP does
// not bind a meaningful resource for tool-call decisions.

forbid(
    principal,
    action == Agentum::Action::"tool:Bash",
    resource
);
