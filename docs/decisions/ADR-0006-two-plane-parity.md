# ADR-0006: Two enforcement planes with different action shapes, kept in parity by mirroring

**Status:** accepted — broadened by ADR-0010 (2026-05-07) and the MCP canonical shape (2026-06-17).
**Date:** 2026-05-03
**Deciders:** Agentum core team
**Tags:** `sdk`, `gateway`, `enforcement`

> **Addendum (supersede-note):** The "two planes (SDK + gateway)" framing here is broadened by [`ADR-0010`](ADR-0010-enforcement-plane-taxonomy.md) — **N planes, one PDP** (SDK in-process, forward proxy, MCP gateway, framework hook, provider webhook, eBPF observation, tool-result, and the R22 LLM reverse proxy). The SDK action shape is `tool:<toolName>` (no `:invoke`); the gateway shape is `http.<method>:<host>:<path>`. The MCP enforcement action shapes (action `mcp.tool.call`, resource `mcp/{server_id}/{tool}`) and the grant-drives-fence model should be recorded in a follow-on ADR.

## Context

Agentum enforces policy in two planes:

1. **SDK plane.** `agentum.init()` patches LLM/MCP clients in-process. The patch sees tool_call objects (named tools, arguments, model output structure). The natural Cedar action UID is `tool:<name>:invoke`.
2. **Gateway plane.** The MITM proxy terminates TLS and inspects HTTP. The proxy sees method, host, path, body — but does not always have the structured tool_call view (e.g., when the body is a non-streaming response that hasn't been parsed yet, or for non-LLM-enforced providers). The natural Cedar action UID is `http.<method>:<host>:<path>`.

Customers can run one plane, the other, or both. Both planes call the same `PolicyEngine` and the same Cedar PolicySet. The question: should the two planes converge on a single action shape, or keep separate shapes?

## Decision

The two planes use **different action shapes**:

- SDK: `tool:<name>:invoke` (and variants like `tool:<name>:stream`)
- Gateway: `http.<method>:<host>:<path>`

Cedar policies are authored per-plane. Logic that needs to apply on both planes is **mirrored** — implemented twice, once in each plane. Mirroring is enforced by convention.

## Alternatives considered

- **Single unified action shape (e.g., always `tool:<name>:*`).** Rejected: the gateway can't always reconstruct a tool name (non-streaming responses, unparsed bodies, non-LLM-enforced providers). Forcing the gateway to wait for parse-completion would either delay enforcement until after the request is forwarded (defeating the gateway's pre-flight angle) or require synthetic action names that don't reflect what the gateway actually saw.
- **SDK-only enforcement.** Rejected: many customers can't or won't ship the SDK (legacy stacks, restricted runtimes). The gateway plane covers them.
- **Gateway-only enforcement.** Rejected: customers who don't deploy a gateway / proxy lose all enforcement. The SDK plane is the in-process answer.
- **Auto-translate gateway action UIDs to tool-shape.** Rejected for v1: brittle across provider envelopes; would require maintaining a translation table that drifts.

## Consequences

- Policy authors must understand both shapes. The Cedar policy templates ship with examples for each. The `cedar-policy` skill calls out which shape applies where.
- A new enforcement feature added in the SDK plane usually needs a corresponding gateway-plane implementation, and vice versa.  Reviewers actively look for missing mirrors.
- Test coverage needs to assert both planes for any rule that should hold universally. End-to-end tests that exercise both are in `crates/agentum-integration-tests/`.
- Audit events from the two planes carry different `action` strings. Dashboards and queries that aggregate "all denials for tool X" must union both shapes. The audit-stream UI handles this; bespoke queries don't.
- Diverging behavior between the two planes is the most common audit finding category (A-cluster, C-cluster). This is the cost we accept for keeping the action shapes honest.

## References

- `sdk/typescript/src/instrumentation/openai-patch.ts:26` — SDK patch entry (tool-shape action emission)
- `sdk/typescript/src/frameworks/langchain.ts:378` — `enforceAllTools` (second SDK plane within TS, same action shape)
- `crates/agentum-llm-filter/src/sse.rs` — gateway SSE filter (http-shape action emission)
- `crates/agentum-gateway/src/enforcer.rs` — gateway enforcement entry
- `docs/architecture/SDK_ENFORCEMENT_MODEL.md`, `docs/architecture/MITM_PIPELINE.md`
