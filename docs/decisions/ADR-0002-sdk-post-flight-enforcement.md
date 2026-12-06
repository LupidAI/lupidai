# ADR-0002: SDK enforcement is post-flight (response rewrite), not pre-flight (request block)

**Status:** accepted
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `sdk`, `enforcement`, `ux`

## Context

The TypeScript SDK patches OpenAI / Anthropic / fetch / `node:http` / MCP-stdio to inject policy enforcement without requiring customer code changes. There were two viable enforcement points:

1. **Pre-flight block:** intercept the outbound request, evaluate policy *before* sending, return an error to the caller if denied. The provider never sees the request.
2. **Post-flight rewrite:** let the request go upstream, intercept the response, drop tool_use blocks (or redact text) on deny, return the edited response to the caller.

The choice has UX, observability, and threat-model implications. It is not obvious from reading any one patch which strategy was chosen, and reviewers have repeatedly flagged the "SDK doesn't pre-flight block" behavior as a bug.

## Decision

The SDK uses **post-flight rewrite**. Patched calls forward the request to the upstream provider unchanged. The response (including SSE streams) is parsed for tool_use blocks; on deny the offending block is dropped, an explanatory error block is appended, and the edited response is returned to the caller. Streams emit denials inline as the iterator advances; the iterator never throws.

## Alternatives considered

- **Pre-flight block.** Rejected: the LLM never sees the prompt context, so it cannot reason about the denial or suggest alternatives. Customer agents would receive an error mid-loop with no useful follow-up; the loop typically terminates rather than recovering. Also: pre-flight requires inspecting the request body before send, which doubles latency (request blocks while we evaluate) and forces fail-CLOSED behavior on transport errors to the policy engine — surfacing every gateway hiccup as a customer error.
- **Proxy redirect** (route the call to Agentum's gateway, which makes the upstream call). Rejected: customer credentials would have to traverse our edge, raising a separate compliance question; also adds a TLS hop's worth of latency.
- **Mutate the request to remove disallowed tools before send.** Rejected: changes the model's reasoning input; creates observability gaps; and is brittle across provider envelope changes.

## Consequences

- The request always leaves the customer's network and is **billed by the provider**. A request that will be denied still incurs cost.
- The LLM sees the full context, can reason about the denial in subsequent turns, and customer agents tend to recover gracefully.
- The gateway plane mirrors this behavior on its SSE filter — the two enforcement planes have parity on the *when* of enforcement, just different *where*. See [`ADR-0006`](ADR-0006-two-plane-parity.md).
- Customers who need pre-flight blocking for policy or cost reasons must use the gateway plane (TLS interception), not the SDK plane. State this in onboarding docs.
- Audit finding A4 calls out the cost/latency surface of post-flight enforcement; the trade-off is intentional but should be measurable on the dashboard.

## References

- `sdk/typescript/src/instrumentation/openai-patch.ts:140` — post-flight rewrite site (drop tool_use, append error block)
- `sdk/typescript/src/instrumentation/openai-patch.ts:26` — `Symbol.for("agentum.openai.patched")` idempotency guard
- `sdk/typescript/src/instrumentation/anthropic-patch.ts` — same pattern, anthropic envelope
- `crates/agentum-llm-filter/src/sse.rs` — gateway-side mirror of the same semantics
- `docs/architecture/SDK_ENFORCEMENT_MODEL.md` — full flow and key design choices
