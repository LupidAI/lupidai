# LLM interception + three-gate decision model

**TL;DR** — Any AI agent, regardless of vendor, eventually speaks one of a handful of LLM HTTP dialects (OpenAI Chat Completions, OpenAI Responses, Anthropic Messages, Google generativeLanguage, Bedrock Runtime). Agentum intercepts at the TLS MITM proxy rather than at the agent SDK so no per-agent integration is required. L.1 made the list of LLM hostnames operator-extensible; L.3 added a discovery tool to find them on a running host; L.2 made blocked tool calls visible to the model instead of silently stripping them; T.1 added Gate 3, argument-level blocklists, so `bash` can be allowed while `bash("rm -rf /")` is denied. The three gates — declared_tools, Cedar, argument blocklist — run in short-circuit order on every LLM response.

## Why MITM instead of SDK integration

The alternative — have every AI agent vendor import an Agentum policy library — fails for the same structural reason Shield rejects SDK-only enforcement: it assumes universal vendor cooperation that will never happen. Claude Code, OpenAI Codex, Aider, Cline, Continue, Cursor, Windsurf, Zed AI, plus dozens of internal-corp agents built on LangChain / LlamaIndex / raw SDKs — covering all of them by SDK integration is an infinite staffing problem.

At the HTTP layer, on the other hand, the agent population collapses to a handful of dialects. If Agentum can MITM the TLS connection, parse the request, evaluate policy against tool_use structures in the LLM response, and return the rewritten body, every agent that uses that dialect is covered automatically.

That MITM capability is delivered by Shield (see [SHIELD.md](SHIELD.md)). Shield redirects the agent's `connect(api.anthropic.com:443)` to `127.0.0.1:7073`; the gateway presents a Shield-installed CA cert for `api.anthropic.com`; the agent's TLS stack trusts it because the launcher installed the CA; the gateway decrypts, inspects, rewrites, re-encrypts upstream. L.1–T.1 is the decisioning that runs inside that MITM.

## L.1 — which hostnames get MITM'd

**The origin story:** the pre-L.1 design was a single hardcoded Rust slice of every LLM-provider hostname the author could find. User feedback was sharp and correct: *hardcoding hosts is a losing game*. Every week a new vendor ships (OpenRouter, Vercel AI Gateway, LiteLLM, Cerebras, Fireworks, Together), and every large customer has their own FQDN (an internal `llm-gw.corp.internal` fronting Azure, for instance). A static Rust slice cannot track this; every hostname addition becomes a release gate for a change that ships from a vendor faster than Agentum ships releases.

L.1 introduced a layered model. The decision to accept/reject a CONNECT goes through:

1. **Canonical seed** (compiled in) — minimal, only hyperscalers with stable hostnames: `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `chatgpt.com`, `.openai.azure.com`, `.bedrock-runtime.amazonaws.com`, `-aiplatform.googleapis.com`. Kept deliberately short.
2. **Operator extensions** (env var + optional file) — `AGENTUM__LLM_DOMAINS_EXTRA="api.openrouter.ai,.vercel-ai.app,llm-gw.corp.internal"`. Exact match or suffix match (leading dot). Strictly additive; operator cannot disable the canonical seed.
3. **Dynamic catalog from central** — *deferred*, tracks policy-bundle-signing work.
4. **Body-shape auto-detect post-MITM** — *deferred*. Plan: if the first request to an intercepted host doesn't parse as a recognizable chat/completions or messages schema, downgrade the CONNECT to a blind tunnel. Closes the false-positive risk from over-eager operator additions.

The "strictly additive" invariant is load-bearing and regression-locked by `extras_never_override_canonical`. Rejected: allow-list-replaces-seed — footgun risk ("we accidentally removed api.openai.com from our list") outweighs flexibility.

Two input channels (env var + file) because operators asked for both. Env is ergonomic for quick shell-launched testing; file is the config-management path rendered by Ansible/Puppet/Chef.

## L.3 — the operator's first run-time feedback loop

`agentum-shield llm-discover` is a read-only, no-root command that parses `/proc/net/tcp{,6}` to enumerate every outbound ESTABLISHED connection, reverse-resolves the remote IP via `getent hosts`, and marks each row as LLM-or-not based on L.1's extras + canonical seed.

Two concrete operator workflows:

- **Pre-deployment audit.** Run on a host *before* installing Shield to see which LLM providers it's already hitting. Any hostname not in the canonical seed drops directly into `AGENTUM__LLM_DOMAINS_EXTRA`. This is the explicit "close the loop" feature — L.1 made the list extensible, L.3 tells operators what to put in it.
- **Post-install verification.** Rows with `via-proxy=yes` confirm Shield is actually intercepting; `via-proxy=no` on an LLM hostname means the MITM isn't active for that agent (wrong cgroup, wrong UID, or agent not in the allowlist).

Reuses `agentum_gateway::llm_domains` as the single source of truth so discovery doesn't drift from MITM reality. Dedupes by remote IP before DNS so hosts with many long-lived connections to the same upstream don't fire one `getent` per connection.

## The three gates

Once a request reaches the gateway and MITM is established, decisioning runs in short-circuit order per LLM response:

```
LLM response (tool_use blocks) 
   │
   ▼
Gate 1 — declared_tools            — identity × tool name allow-list
   │ (pass: go on; deny: drop + notice)
   ▼
Gate 2 — Cedar policy              — principal × action × resource
   │ (pass: go on; deny: drop + notice)
   ▼
Gate 3 — argument blocklist (T.1)  — regex match on argument payload
   │ (Warn: allow + metric; Block: drop + notice; BlockAndAlert: drop + notice + alert)
   ▼
Response rewriter (L.2)            — prune blocked tool_use, inject notice
```

Each gate is strictly cheaper than the next; ordering is optimization as well as correctness. Gates 1/2 deny-by-name cheaply, so Gate 3's regex work only runs on calls already heading for allow.

### Gate 3 — why it exists

Gates 1/2 cover "is this identity allowed to call this tool?" but not "is this *use* of an allowed tool safe?". The canonical example, live in the T.1 test fixture: an operator allows an agent to call `bash` (Gate 1 pass, Gate 2 pass) but wants to deny `bash("rm -rf /")`. Before T.1, that required a prompt-filter heuristic and trusting it. With Gate 3 it's a rule.

```
policy:
  - tool_name: "bash"
    pattern:   "rm\\s+-rf"
    severity:  "block_and_alert"
  - tool_name: "*"
    pattern:   "sk-[A-Za-z0-9]{30,}"
    severity:  "block"
```

Severity is a tri-state: `Warn` (allow, log, metric — the staged-rollout lane), `Block` (deny), `BlockAndAlert` (deny + fire an alert). Warn exists because operators need to deploy a new rule at non-zero risk of false-positive: ship in Warn, read metrics for a day, flip to Block when the false-positive rate is acceptable. Rejected: bool deny/allow (no rollout lane) and four-way including Audit (redundant — Warn already logs+metrics without blocking).

Regex via the Rust `regex` crate, which is linear-time by construction — no ReDoS surface. Rejected `fancy-regex` (backtracking risk in a hot path). Compiled once at gateway startup; malformed patterns fail loudly in startup logs rather than silently per-request.

### The id-based rewriter fix

Gate 3 introduced a subtle correctness hazard. Before T.1, two calls with the same tool name were always same-fate — Gates 1/2 denied by name, so the response rewriter's `content.retain(|c| !blocked_names.contains(c.name))` was correct. With Gate 3, two `bash` calls with different `cmd` arguments can have different fates. Pruning by name would remove both.

T.1 switched the rewriter to match on `tool_use.id`, which `ToolCallDecision` already carried. No schema change; a one-line fix rippled through several tests. The principle: when adding a gate that breaks a previously-safe invariant (same-name → same-fate), audit the entire downstream path for code that relied on that invariant.

## L.2 — blocked-tool response injection

The pre-L.2 response rewriter silently stripped blocked tool_use blocks. The result was terrible UX: the agent's response appeared to contain tool calls that never generated results, the agent retried, the LLM hallucinated a result to fill in, and nobody told the end user the request had been blocked.

L.2 defaulted to `InjectNotice`: prune the blocked tool_use AND append a first-class assistant message block carrying a brand-prefixed notice.

```
⚠️ [Administrator policy block — Agentum]
The tool `bash` is not permitted by your organization's policy.
Reason: <policy-reason-or-empty>
This action cannot be performed. Please inform the user and,
if appropriate, suggest an allowed alternative — do not retry this tool.
```

Three architectural decisions:

1. **Inject as a first-class message block, not a `tool_result`.** A `tool_result` would loop the agent back through tool-use reasoning. A plain text/assistant message tells the model to stop and respond. The literal "do not retry this tool" text in the notice is a further retry-loop guardrail.
2. **Brand-prefix `[Administrator policy block — Agentum]`.** Unambiguously pattern-matchable by log pipelines and by system prompts that want to special-case the block. Rejected: generic "blocked by policy" (collides with other vendors' wording), brand-only (too easy to confuse with organic assistant text).
3. **Per-provider shape parity with native output.** Anthropic gets `{type:"text"}` because that's what mixed text/tool_use content already looks like; OpenAI Responses gets `{type:"message", content:[{type:"output_text"}]}`. Rejected: single "text" shape — would force every downstream client to special-case our format.

`Strip` mode is retained as opt-in for operators whose audit frameworks already synthesize a blocked-tool notice downstream. `RewrittenResponse.injected_notices: Vec<String>` surfaces only actual injections, not intent; Strip mode leaves it empty so audit can count "how many notices did the model actually see" separately from "how many tool calls were blocked".

## Operator ergonomics throughout

The pattern across L.1–T.1 is consistent:

- **Sensible default, operator extension.** Canonical seed covers the 80%; `AGENTUM__LLM_DOMAINS_EXTRA` covers the rest.
- **Visible operator feedback.** `llm-discover` tells operators what to put in extras; startup logs name the rule count ("compiled argument-blocklist rules for Gate 3 count=3"); the brand-prefixed notice makes blocks greppable.
- **Never silent-fail on operator misconfig.** Bad regex → startup error, not per-request 500. Bad policy bundle → refuse to load. Missing canonical host in extras → impossible by design.

These are instances of the broader operator-ergonomics theme.

## Latency budget

Hot path per LLM response:

| Stage | Budget | Notes |
|---|---|---|
| L.1 CONNECT decision | <1 µs | `HashSet::contains` + short linear scan over suffix vec |
| Gate 1 (declared_tools) | µs-range | HashMap lookup per tool |
| Gate 2 (Cedar) | µs to low-ms | Cedar eval; policy count dependent |
| Gate 3 (arg blocklist) | O(rules × arg-size) | Linear-time DFA; empty-vec short-circuit when no rules |
| Rewriter (L.2) | O(blocked-count) | one JSON mutation per blocked tool call |

Empty-vec guards throughout; if an operator has no Gate 3 rules the hot path pays nothing.

## Deferred / roadmap

- **Dynamic LLM-domain catalog from central** (L.1 layer 3) — requires policy-bundle-signing so Shield can trust the central-supplied catalog.
- **Body-shape auto-detect** (L.1 layer 4) — downgrade over-eager extras additions to blind tunnel when the body doesn't parse as a recognized LLM dialect.
- **Structured argument matching** (T.1 follow-up) — match by JSON path, not flat regex, so `tool.args.command` can be matched without regex escaping through the outer JSON structure.
- **Notice localization** (L.2) — operator-configurable notice text; today English-only.
- **Double-notice detection** — for deployments running Agentum behind another policy layer that already injects a brand-prefixed notice.

## Cross-references

- Adjacent subsystems: [SHIELD.md](SHIELD.md) (delivers the MITM), [POLICY_DISTRIBUTION.md](POLICY_DISTRIBUTION.md) (delivers the Cedar + Gate 3 rules), [OBSERVABILITY.md](OBSERVABILITY.md) (audit stream for every decision).
