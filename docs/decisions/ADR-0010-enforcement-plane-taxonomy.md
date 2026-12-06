# ADR-0010: Enforcement plane taxonomy and customer-shape matrix

**Status:** accepted — amended 2026-06-12 / 2026-06-10.
**Date:** 2026-05-07
**Deciders:** Agentum core team (Nikhil-Gopal-S)
**Tags:** `architecture`, `enforcement`, `interception`

> **Addendum (2026-06-12 / 2026-06-10):** (1) The "descoped for v1" rationale used to reject system-wide TLS MITM (shield-proxy) is **obsolete** — endpoint/EDR is first-class in scope per the 2026-06-12 owner decision; see the corrected note inline at "Alternatives considered". (2) A live plane is missing from the taxonomy below: **P-R22-PROXY** — the R22 LLM reverse proxy on port :7081 (zero-code repoint of an agent's LLM base URL to the `agentum-pdp` sidecar; proven live with LobeChat + DeepSeek; `decision_source = r22_proxy`). It is added to "The planes" table and admitted past the "closed for v1.5" gate. See `AGENTUM_ENGINE.md` §4.

## Context

Agentum's original architecture shipped **one** runtime enforcement plane: in-process monkey-patching of `globalThis.fetch`, `node:http`, `Completions.prototype.create`, `Messages.prototype.create`, and `Client.prototype.callTool`. This plane has documented protocol-coverage gaps (`node:http2`, gRPC, WebSocket, Bedrock, Realtime API, Cohere streaming, Gemini `:streamGenerateContent`) and same-realm bypass exposure (any code in the agent process can `delete` the patches).

The L01–L07 program of work moves the **decision** engine from the central API into a customer-side sidecar (`crates/agentum-pdp/`). It does **not** change interception coverage — every documented gap above is still uncaught after L-series ships. Treating L-series as "the protocol-agnostic fix" is a category error: it solves latency, not coverage.

Two research passes (the design discussion that generated this ADR, plus a protocol-agnostic-interception literature review) converge on the same conclusion: **no single interception primitive satisfies the goal of "any agent, any deployment, any protocol, any LLM provider"**. The honest architecture is plane-modular, with the customer assembling the set that matches their deployment shape.

This ADR makes that taxonomy load-bearing. Without it, future plane specs (F01–F05, O01) collide with the existing "SDK is the entire enforcement plane" framing in the brief and have nowhere to anchor.

### Relationship to ADR-0006 (two-plane parity) and N01 (ADR-0009 plane contract)

- ADR-0006 ("two-plane parity") asserts that web/SDK and endpoint/MITM evaluate the same Cedar against the same context. This ADR generalizes that: **N planes, one PDP**. Parity becomes "every plane that calls `/v1/authorize` gets the same decision for the same input."
- N01 (ADR-0009, in-flight) defines the *crate-level* dependency contract (core / web / endpoint tiers). This ADR defines the *runtime-plane* taxonomy. They are orthogonal: a crate-level tier is "where code lives," a runtime plane is "where interception happens." Both are needed.

## Decision

Adopt the following enforcement plane taxonomy. Every interception plane is **optional**, **modular**, and **calls the same PDP** for decisions.

### The planes

| Plane ID | Where it intercepts | Trust realm | Best for | Out of scope on |
|---|---|---|---|---|
| **P-INPROC** | Same-process patches of `fetch`/`http`/vendor SDK prototypes | Same realm as agent | Edge / Lambda / Workers / browser — only place these can run | Adversarial agents in the same process |
| **P-PROXY** | Out-of-process forward HTTP proxy (`HTTPS_PROXY`), agent-process-scoped CA | Out of agent realm | K8s / EC2 / ECS / Fargate; closes HTTP/2 / gRPC / WS gap | Edge / Lambda (no sidecar possible) |
| **P-MCP-GW** | Standalone MCP gateway on the MCP wire | Out of agent realm | Heavy MCP users (Claude Desktop, IDE agents, Cursor) | Non-MCP traffic |
| **P-FW-HOOK** | Framework execution-boundary hook (LangChain `BaseTool.run`, Vercel AI SDK `tool()`, etc.) | Same realm as agent | In-process tool dispatch with no wire envelope | Frameworks not in the support matrix; jailbroken agents same-realm |
| **P-PROVIDER** | LLM-vendor cooperative webhook (Bedrock Guardrails, Anthropic tool-review where available) | Provider's realm | Tamper-resistant single-provider deployments | Multi-provider; non-cooperating providers |
| **P-EBPF-OBS** | eBPF uprobes / kprobes for passive observation | Kernel | Linux self-hosted; bypass detection (correlator, OAIL) | macOS / Windows / managed serverless |
| **P-RESULT** | Tool-*result* content inspection (post-execution, pre-LLM-reentry) | Whichever plane already mediates the tool call | Prompt-injection-via-tool-result | Free-text harms unrelated to tool flow |
| **P-R22-PROXY** (added 2026-06-10) | LLM reverse proxy on :7081 — agent's LLM base URL repointed to the `agentum-pdp` sidecar | Out of agent realm (sidecar) | Zero-code governance of any agent whose LLM base URL can be repointed (proven live with LobeChat + DeepSeek); `decision_source = r22_proxy` | Agents that hard-pin a base URL / cannot be repointed |

This list is **closed for v1.5** except the 2026-06-10 addition of **P-R22-PROXY** above. New planes go through an ADR amendment.

### What every plane must do

1. **Call `/v1/authorize` on the unified PDP.** No plane evaluates Cedar directly. (Exception: P-PROVIDER is constrained by the provider API; the SDK side translates Cedar → provider-rule-language.)
2. **Emit audit with `decision_source ∈ {inproc, proxy, mcp_gateway, framework_hook, provider_webhook, ebpf_obs, result_inspect}`.** Extends L06's `decision_source` enum.
3. **Be opt-in.** A customer running just P-INPROC must continue to work exactly as today.
4. **Honor fail-CLOSED defaults** unless the cardinal rule for that plane explicitly says otherwise (P-EBPF-OBS is observation-only and never enforces).

### Customer deployment-shape → recommended plane bundle

| Deployment shape | Recommended bundle | Honest gaps |
|---|---|---|
| Vercel Edge / CF Workers / Lambda | P-INPROC | Adversarial agent bypass; node:http2 / gRPC / WS uncaught |
| Standard Node/Python on EC2 / ECS / Fargate | P-INPROC + P-PROXY | In-process tool dispatch; framework-internal tool calls |
| K8s self-hosted Linux | P-INPROC + P-PROXY + P-EBPF-OBS | Same as above; eBPF requires `CAP_BPF` |
| MCP-heavy (Claude Desktop / IDEs) | P-INPROC + P-MCP-GW | Non-MCP egress |
| Anthropic-only or Bedrock-only enterprise | P-INPROC + P-PROVIDER | Lock-in to that provider's enforcement API |
| LangChain/CrewAI in-process tools, no wire envelope | P-FW-HOOK + P-INPROC | Frameworks not in the matrix; arg-body opacity |
| Browser / Electron / computer-use agents | P-INPROC only (best-effort) | All of P-INPROC's gaps; documented as weakest tier |

This table lives in `docs/architecture/ENFORCEMENT_PLANE_BUNDLES.md` (created alongside this ADR). It is the canonical source operators consult.

### Things this ADR explicitly does *not* claim

- **No plane is adversary-proof against an attacker who controls both the agent process and the deployment environment.** P-PROVIDER is closest, scoped to one provider.
- **No bundle covers browser-runtime agents past best-effort.** Computer-use / browser-use agents need primitives outside this taxonomy (accessibility-API monitoring, OS sandboxing, hardware attestation).
- **Argument-body inspection for high-risk tools (`bash`, `python_exec`, `browser_navigate`) is orthogonal to plane choice.** Cedar matches envelopes; deep arg-body matching is a separate problem (see R02).

## Alternatives considered

- **Stay with single-plane in-process SDK + central PDP.** Rejected: documented protocol-coverage gaps continue to leak; "absolute runtime security" claims are unsupportable.
- **Resurrect system-wide TLS MITM (shield-proxy) as the universal answer.** Was rejected at the time as out of scope for v1; **that descoping is obsolete — endpoint/EDR (incl. shield-proxy) is now in scope per the 2026-06-12 owner decision.** It remains not chosen as the *universal* answer because it is operationally heavy (system trust-store CA install) and the more-targeted P-PROXY closes the same coverage gap with less footprint. See ADR-0011 for the per-process-CA vs system-CA carve-out distinction.
- **Mandate every customer run all planes.** Rejected: doesn't fit edge/serverless deployments; doubles operator complexity for the 80% of customers whose threat model doesn't justify it.
- **Build a single new "universal" plane (e.g., WASM tool sandbox).** Rejected for v1.5: requires customers to rewrite their agent runtime; not a primitive Agentum can ship as a library.

## Consequences

- F01–F05 specs gain a documented home and a dependency anchor.
- Marketing language shifts from "in-process governance for any agent" to "defense-in-depth runtime governance with a deployment-shape matrix." The brief's §6.1 sentence "There is no agent / sidecar / daemon running outside the customer process" becomes false post-F01 and must be updated alongside this ADR.
- The `decision_source` enum (L06) expands. Migration coordinated with L06.
- Operators who today run only P-INPROC are unaffected. Adding planes is additive.
- Each new plane brings a new bypass surface. Fail-CLOSED defaults and audit completeness across planes (so OAIL-style correlation can detect gaps — see O01) are non-negotiable.

## Assumptions flagged for review

- **A1 (load-bearing for the bundles table):** The customer-shape categories above match real Agentum customer distribution. **Not codebase-verifiable.** Confirm with sales/CS before customer-facing materials reference the table.
- **A2:** P-PROVIDER is realistic in the v1.5 timeframe — Bedrock Guardrails is GA (verified externally; not codebase-verifiable here), Anthropic tool-review is in private preview (claimed; needs verification per R05).
- **A3:** P-RESULT is a distinct plane, not just a hook on each existing plane. The decision could go either way; this ADR treats it as distinct so the audit `decision_source` separates "tool call denied" from "tool result blocked." Revisit during F05 design.
