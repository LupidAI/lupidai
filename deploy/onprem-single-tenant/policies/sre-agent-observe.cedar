// sre-agent-observe.cedar — R01 phase 1a: onboard SRE agent in OBSERVE.
//
// Use with the device-agent's governance posture set to "observe". With this
// policy nothing the agent does can be blocked even if the posture ever falls
// back to enforce (e.g. a long central outage), with one exception: an SSM call
// whose checked command may differ from what AWS runs (R21, rule at the end) is
// flagged would-block in Observe and blocked under enforce. Every tool call, every program
// a shell command runs (including inside $(..), pipelines, loops, functions,
// sh -c, `aws ssm send-command` payloads and `ssh host '…'`) and every fact
// about it is still evaluated and recorded centrally, so the observed-commands
// view shows exactly what sre-agent does.
//
// Replace <AGENT_ID> with the SRE agent device agent id when applying, or apply
// it through the console policy editor for that agent (two approvers).

// LLM, tools and MCP — the endpoint default baseline.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"prompt",
        Agentum::Action::"tool",
        Agentum::Action::"mcp"
    ],
    resource
);

// Every program of every shell tool, locally and on remote hosts
// (tool:<t>:* covers tool:<t>:@ssm:*, @ssh:*, @kexec:*, aws:<svc>:<op>, …).
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:*",
        Agentum::Action::"tool:Bash:*"
    ],
    resource
);

// Commands Lupid cannot fully analyse (dynamic eval, sourced files, syntax the
// grammar rejects, …) are permitted too in this phase: they are recorded with
// their reason codes so the enforce policy can be tuned on real data.
// `tool:<t>:@unanalyzable` is deliberately outside the tool:<t>:* hatch, so it
// must be named explicitly.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:@unanalyzable",
        Agentum::Action::"tool:Bash:@unanalyzable"
    ],
    resource
);

// R21: --cli-input-json / --cli-input-yaml can override what Lupid reads from
// --parameters and --document-name, so the recorded remote command might not be
// the one AWS runs. In Observe this marks the call would-block in the audit
// instead of recording a harmless-looking command as if it were the real one.
forbid (principal, action, resource)
when {
    context has aws && context.aws has service && context.aws.service == "ssm" &&
    context has flags && context.flags.containsAny(["--cli-input-json", "--cli-input-yaml"])
};
