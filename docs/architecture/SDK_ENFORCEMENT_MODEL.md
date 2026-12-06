# SDK Enforcement Model

## What this is

How the TypeScript SDK enforces policy on LLM tool-calls without changing customer code. The model is **autopatch-on-init + post-flight rewrite**: `agentum.init()` patches every supported LLM/MCP client object; each patched call goes upstream unchanged, the response is intercepted, and the response is *edited* on deny rather than the request being blocked. There is a second, opt-in enforcement plane for LangChain users (`enforceAllTools`) that wraps tools individually; the two planes compose.

## End-to-end flow

The path from `agentum.init()` to a rewritten response.

1. `init(opts)` is called (`sdk/typescript/src/init.ts:118`). Reads env (`AGENTUM_BASE_URL`, `AGENTUM_API_KEY`, `AGENTUM_AGENT_NAME`), calls `ensureAgent()` to obtain a stable agent_id.
2. `init()` constructs a `CedarToolCallClient` singleton (`sdk/typescript/src/evaluation/cedar-client.ts:45`) bound to the gateway's `/sdk/evaluate` endpoint.
3. `init()` dynamically imports OpenAI / Anthropic / MCP SDK modules. For each module found, it installs the corresponding patch (no-op for missing modules).
4. `installOpenAIPatch(evaluator)` (`sdk/typescript/src/instrumentation/openai-patch.ts:26`) checks `Symbol.for("agentum.openai.patched")` on the prototype. If present, returns (idempotent). Otherwise wraps `OpenAI.chat.completions.create` and stamps the symbol.
5. `installAnthropicPatch`, `installFetchInterceptor`, `installNodeHttpInterceptor`, `installMcpStdioPatch` follow the same pattern, each guarded by its own `Symbol.for` (see SYSTEM_MAP.md crate table for anchors).
6. Customer code makes a vanilla `new OpenAI().chat.completions.create({...})` (no Agentum import in the call site).
7. The patched wrapper at `openai-patch.ts:~110` intercepts the call, classifies the host via `host-registry.ts:classify()`, and forwards the request to the upstream provider unchanged.
8. The fetch-interceptor (if active) coalesces in-flight requests with the same `(session, tool_call)` key to avoid double-evaluation when both autopatch and `enforceAllTools` see the same call.
9. The response arrives. For non-streaming, the patch parses tool-calls via `wire-parsers.ts::extractToolCalls()`. For SSE, the patch wraps the async iterator and parses tool_use blocks per chunk.
10. For each tool-call extracted, the patch calls `CedarToolCallClient.evaluate(toolCall, session)` (`cedar-client.ts:45`), which POSTs an `AuthzRequest` (agent_id, action=`tool:<toolName>`, resource, context) to `<base_url>/sdk/evaluate`.
11. The handler at `crates/agentum-api/src/routes/sdk.rs:828` routes into `state.policy.evaluate(req)`.
12. `PolicyEngine::evaluate` (`crates/agentum-authz/src/policy.rs:305`) checks the decision cache (5-tuple hash). On miss, runs Cedar via `run_cedar()` and parses `@advice` annotations.
13. The handler returns `{ allowed, rule_id, advice[] }` to the SDK.
14. On `Deny`, the post-flight rewrite at `openai-patch.ts:~140` drops the offending tool_use block from the assistant message, appends an error notice block, and emits a local audit event.
15. The edited response is returned to the customer. Streams emit denials inline as the iterator advances; the iterator never throws — it yields a final block describing the denial.

## Key design choices

- **Post-flight rewrite, not pre-flight block** — see [`ADR-0002`](../decisions/ADR-0002-sdk-post-flight-enforcement.md). The request always reaches the provider; the response is the enforcement surface.
- **Idempotent patching via `Symbol.for`** — the Symbol is the single source of truth for "already patched"; do not gate on prototype identity.
- **Two enforcement planes** — see [`ADR-0006`](../decisions/ADR-0006-two-plane-parity.md). Autopatch (every supported client) + LangChain `enforceAllTools` (per-tool wrapper) compose; both call the same evaluator.
- **Fail-CLOSED on transport timeout** — see [`ADR-0004`](../decisions/ADR-0004-cedar-fail-closed-on-context-parse.md) and `cedar-client.ts:45` (200 ms default timeout). When the gateway is unreachable, the SDK denies.
- **Lazy Node imports** — every Node-only path (`node:crypto`, `node:http`) is loaded via dynamic `import()` inside the function that needs it, so the package is consumable from edge runtimes that don't have a `node:` namespace.

## MCP tool-call enforcement (grant-drives-fence)

MCP tool calls are governed by the same evaluator but on a canonical, MCP-specific shape:

- Action `mcp.tool.call`, resource `mcp/{server_id}/{tool}` (all four planes — R22, PDP `/v1/authorize`, central `/sdk/evaluate`, cloud gateway — speak this canonical form, dual-accepting legacy shapes).
- **Grant drives the fence:** the agent's grant `allowed_tools` is the tool-level allowlist. The fence enforces it directly (grant-drives-fence) rather than relying on Cedar alone; Cedar is a secondary permit. The SDK-side fence flags are `mcp_fence_enabled` (safe-by-default ON) and `mcp_granted_tools`.

See [`AGENTUM_ENGINE.md`](AGENTUM_ENGINE.md) §4 (R22 zero-code plane) for the full model.

## Common mistakes

- **Calling `init()` from customer module-init code expecting it to block.** It returns a `Promise<AgentumRuntime>`; the patches are installed when the promise resolves. Code that calls `new OpenAI()` synchronously in the same tick as `init()` will not be patched on that first call. Audit finding A2 is rooted here.
- **Assuming the SDK enforces on the request side.** It does not. A request that is going to be denied still leaves the customer's network and is billed by the provider. If you need pre-flight block semantics, that lives in the gateway plane, not the SDK plane (audit finding A4).
- **Mutating a request to "fix" it before sending.** The patch is forbidden from mutating requests; ADR-0002 is load-bearing on this. Mutations would change the model's reasoning input and create observability gaps.
- **Adding a new patch without an idempotency Symbol.** Every new interceptor must claim a `Symbol.for("agentum.<name>.patched")` and check it on entry; otherwise `init()` becomes non-idempotent and double-audits.
- **Cohere / Gemini.** These are classified **and enforced** in the SDK fetch interceptor (audit finding A1 closed; `host-registry.ts` + `fetch-interceptor.ts`). The autopatch covers OpenAI, Anthropic, MCP, Cohere, Gemini, and raw fetch/http. Parity across `node:http`/undici + Bedrock enforcement remains in flight (GR-18) — see the "Where MITM is not universal" subsection of [`MITM_PIPELINE.md`](MITM_PIPELINE.md).

## See also

- [`ADR-0002`](../decisions/ADR-0002-sdk-post-flight-enforcement.md) — post-flight rewrite rationale
- [`ADR-0004`](../decisions/ADR-0004-cedar-fail-closed-on-context-parse.md) — fail-CLOSED defaults
- [`ADR-0006`](../decisions/ADR-0006-two-plane-parity.md) — two-plane action-shape parity (broadened by ADR-0010 to N planes)
- [`AGENTUM_ENGINE.md`](AGENTUM_ENGINE.md) — agent-side engine map (§4 R22 zero-code plane, MCP grant-drives-fence)
