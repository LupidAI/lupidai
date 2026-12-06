// endpoint_default.cedar — installed by WS-MC-02 at endpoint-mode project create.
//
// Permits LLM-layer actions only. Mirrors the SDK default_observe permit shape
// but pins the principal to the endpoint-bound agent.
//
// Variables resolved at render time:
//   <AGENT_ID>  the agent UUID minted in the atomic project-create
//               transaction. This is the row that /device/enroll later
//               binds device_id onto (WS-MC-03).
//
// Spec WS-MC-02 §A3 (DECIDED): endpoint template binds to
//   Agentum::Agent::"<AGENT_ID>"
// rather than Agentum::Device::"…". Rationale: the agent row in `agents` is
// what Cedar already references at evaluation time (the gateway constructs
// Agentum::Agent principals from the session); `device_id` is an attribute
// of the agent, not a separate principal. This matches how endpoint events
// flow through the gateway today (R20 + the WS-21 AgentResolver returns an
// agent_id from a device-scoped session).
//
// History: earlier revisions carried an EDR tripwire clause predicated on the
// (since-reversed) "endpoint plane is prompt+tool+MCP only" cardinal rule. The
// 2026-06-12 owner decision made EDR-style capabilities first-class product
// features, so a default policy blanket-denying those actions would block an
// in-scope feature — and the tripwire's advice directive was not in the
// central allowlist, which broke policy load outright (OPEN-37 regression).
// The clause was removed; EDR governance is now expressed through operator and
// capability policies. See agentum-policy-bundle/src/templates.rs for the
// regression-guard test that pins this removal.

permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"prompt",
        Agentum::Action::"tool",
        Agentum::Action::"mcp"
    ],
    resource
);

// Shell tools (Task 2b backward compatibility). Per-command shell sub-actions
// (`tool:<tool>:<bin>[:<verb>]`) are NOT members of the `tool` umbrella above;
// their only parent is the opt-in `tool:<tool>:*`. To keep pre-existing
// endpoint projects on their earlier behaviour (every command of a permitted
// shell tool runs), the default opts each default shell tool name
// (shell-proxy AGENTUM_SHELL_TOOLS default) into its hatch. Agents that need
// a per-command allow-list (e.g. SRE agent) replace this default policy.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:*",
        Agentum::Action::"tool:Bash:*",
        Agentum::Action::"tool:shell:*",
        Agentum::Action::"tool:exec_command:*",
        Agentum::Action::"tool:run_shell_command:*"
    ],
    resource
);

// Floor (R01 §3.4). ONE forbid that reproduces the shell parser's historical
// hard refusals as data, so a default device keeps today's protections now
// that the analyzer reports them in `context.floor` instead of refusing
// outright. The codes (see `ENDPOINT_FLOOR_CODES` in agentum-policy-bundle,
// same order) are computed per execution by the shell analyzer.
//
// The list is EXACTLY the analyzer's legacy floor codes (one per historical
// refusal). The analyzer's advisory codes without a historical counterpart
// (`interactive_remote`, `interactive_program`, `ssh_tunnel_or_exec`,
// `db_client_escape`) are deliberately NOT listed: a default device behaves
// exactly as before (owner decision, R01). Custom policies may forbid them.
//
// - Custom policies decide for themselves: an operator who replaces this
//   default policy (e.g. SRE agent) is NOT bound by the floor and may permit,
//   forbid or scope any of these conditions however they like.
// - `tool:<tool>:@unanalyzable` is deliberately NOT under `tool:<tool>:*`,
//   so it is never allowed by the hatch above and needs an explicit permit.
// - `context has floor && ...` keeps the rule safe when the context is null /
//   absent or the key is missing: the condition is simply false instead of
//   erroring (Cedar skips a forbid whose condition errors, which would be a
//   bypass).
forbid (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:*",
        Agentum::Action::"tool:Bash:*",
        Agentum::Action::"tool:shell:*",
        Agentum::Action::"tool:exec_command:*",
        Agentum::Action::"tool:run_shell_command:*"
    ],
    resource
)
when {
    context has floor && context.floor.containsAny([
        "kube_context_flag",
        "kube_credential_flag",
        "kube_file_input",
        "kube_raw",
        "kube_writes_local",
        "kube_url_arg",
        "sensitive_path",
        "output_redirect_file",
        "inline_code",
        "jq_hazard",
        "recursive_sensitive_root",
        "pager_risk",
        "git_output_or_extdiff",
        "exec_path",
        "stdin_inherited",
        "date_set_or_file_glob",
        "tail_plus",
        "grep_long_option",
        "dangerous_env"
    ])
};
