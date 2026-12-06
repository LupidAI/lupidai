// examples-r23.cedar — R23 examples: grouping nodes, canonical MCP ids, tool
// arguments, flag values and remote AWS profile/region.
//
// These are the examples of `.claude/plan/issues/R23-policy-foundation.md`
// (§1.4, §3, §5.1, §5.3) as one tested fixture: they validate against the
// generated Cedar schema (`crates/agentum-policy-model/schema/`), no rule
// here may error on any plane's context, and each decides what its comment
// says (`crates/agentum-integration-tests/tests/r23_policy_foundation.rs`:
// `r23_no_forbid_errors_sweep`, `r23_examples_validate_against_schema`,
// `r23_examples_decide_as_documented`).
//
// They are EXAMPLES, not a policy to apply as is. Copy the rule you need,
// replace <AGENT_ID> with the agent id and the values with yours.
//
// Needs an R23 engine (policy model 3): `context.arguments`, `flag_values`,
// `remote.profile`, `mcp.registered` and the grouping nodes do not exist on
// older engines. The save-time validator reports `needs_engine` for an agent
// with an older engine bound.

// ── §1.4 Program grouping nodes ─────────────────────────────────────────────

// Every kubectl verb, from any shell tool: `program` is the umbrella of every
// program request (tool:<shell>:<bin>…); it is NOT under `tool`.
forbid (principal, action in Agentum::Action::"program", resource)
when { context.bin == "kubectl" && !["", "r0", "r1"].contains(context.kube.context) };

// Every kubectl verb of the `bash` tool: tool:bash:kubectl:* covers
// tool:bash:kubectl:get, tool:bash:kubectl:logs, …
permit (principal == Agentum::Agent::"<AGENT_ID>", action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { ["get", "describe", "logs", "top"].contains(context.verb) };

// ── §1.4 MCP least privilege, the same rule on every plane ──────────────────

// tool:mcp:<server>:<tool> is the canonical id of an MCP tool call, whatever
// the wire name (mcp__github__x, x_mcp_github, mcp.tool.call on mcp/<sid>/x).
// <server> is the REGISTERED server; a server known only by the name a client
// gave it is `~<name>`, so it can never satisfy a rule on tool:mcp:github:*.
forbid (principal, action in Agentum::Action::"tool:mcp:*", resource)
unless { context.mcp.registered };

forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
unless { ["get_issue", "list_issues", "search_code", "create_issue"].contains(context.mcp.tool) };

// `==` on a canonical id is read as `in` at load (it is never the request
// action itself).
permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:mcp:github:create_issue", resource)
when { context.arguments has repo && context.arguments.repo == "acme/sre-runbooks" };

// ── §3 Tool-call arguments ──────────────────────────────────────────────────

// Typed by the tool's descriptor (built-in `Write`): every argument is
// optional, so guard it with `has`.
forbid (principal, action == Agentum::Action::"tool:Write", resource)
when { context.arguments has file_path && context.arguments.file_path like "/etc/*" };

// The two rules below cover every tool call on every plane: `tool` is the
// umbrella of the tool calls of the endpoint, the cloud gateway, R22 and the
// SDK; the MCP gateway's request action `mcp.tool.call` is under `mcp`, not
// `tool`, and reaches these rules only through the canonical `tool:mcp:*`.

// "Anywhere in the arguments": the canonical JSON of the MASKED projection.
// It is not the whole call: each string is in it only up to its first 512
// bytes, the whole text only up to 4096 bytes, and an array of objects or a
// record deeper than four levels not at all. A padded or nested value walks
// past this rule unless the fail-closed rule below is there too.
forbid (principal, action in [Agentum::Action::"tool", Agentum::Action::"tool:mcp:*"], resource)
when { context.arguments_text like "*.aws/credentials*" };

// Fail closed on what could not be shown to Cedar (`context.arguments_meta`):
// - `unparsed`: the arguments are not a JSON object;
// - `type_mismatch`: a declared argument has another type than its tool
//   descriptor says, so it was left out;
// - `truncated`: the text was cut at 4096 bytes (the root pointer "") or a
//   PATH argument was cut at 512 bytes (no real path is that long; padding
//   is). Other cut strings are not denied here: a Write `content`, an Edit
//   `new_string` or a shell `command` over 512 bytes is an ordinary call, and
//   `!context.arguments_meta.truncated.isEmpty()` would deny every one of
//   them. Write a rule on a shell command on its program requests
//   (`action in Agentum::Action::"program"`, `context.files.joined`), not on
//   arguments_text;
// - `dropped`: an argument was left out (an array that holds objects, a
//   record too deep, a key Cedar cannot carry). TodoWrite and MultiEdit take
//   arrays of objects by design and are exempt; this rule DENIES every other
//   tool that does (many MCP tools do): add their names to the list.
forbid (principal, action in [Agentum::Action::"tool", Agentum::Action::"tool:mcp:*"], resource)
when { context.arguments_meta.unparsed ||
       !context.arguments_meta.type_mismatch.isEmpty() ||
       context.arguments_meta.truncated.containsAny(["", "/file_path", "/path", "/notebook_path", "/filePath", "/absolute_path"]) ||
       (!context.arguments_meta.dropped.isEmpty() && !["TodoWrite", "MultiEdit"].contains(context.tool)) };

// ── §5.1 Flag values ────────────────────────────────────────────────────────

// `journalctl --unit=nginx`, `--unit nginx`, `-u nginx` and `-unginx` all bind
// to flag_values["--unit"] = ["nginx"].
permit (principal == Agentum::Agent::"<AGENT_ID>",
        action in [Agentum::Action::"tool:bash:journalctl", Agentum::Action::"tool:bash:@ssm:journalctl"], resource)
when { context.flag_values has "--unit" && ["nginx", "redis"].containsAll(context.flag_values["--unit"]) &&
       !context.flags.containsAny(["-f", "--follow"]) };

forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { context.flag_values has "--since" && !["5m", "15m", "1h"].containsAll(context.flag_values["--since"]) };

// ── §5.3 Remote facts: the outer AWS profile of an SSM command ──────────────

// The command inside `aws ssm send-command` carries the profile and region of
// the aws call that sends it ("*" when they are set at run time).
forbid (principal, action in Agentum::Action::"tool:bash:@ssm:*", resource)
unless { (context.remote.profile == "r0"    && ["i-0aaa", "i-0bbb"].containsAll(context.remote.targets)) ||
         (context.remote.profile == "infra" && ["tag:SreAgentTarget=true"].containsAll(context.remote.targets)) };
