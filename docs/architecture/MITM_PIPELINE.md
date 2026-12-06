# Gateway MITM Pipeline

> **STATUS: IN SCOPE.** The endpoint/MITM/EDR plane (shield-proxy, mitm-core, llm-filter, injector, local-ca, tls-probe-resolver) is first-class scope (scope decision of 2026-06-12). A separate R22 LLM reverse-proxy plane (port :7081, zero-code repoint of an agent's LLM base URL to the PDP sidecar) also exists — see `AGENTUM_ENGINE.md` §4–§5 (shape-C endpoint plane). The pipeline detail below is current; cross-check the safe-by-default posture note under "Key design choices".

## What this is

How a TLS connection from a customer agent to an LLM provider is terminated, inspected, policy-evaluated, and forwarded by the gateway (cloud) and shield-proxy (endpoint). The gateway and shield-proxy are *separate binaries* that share scaffolding via `agentum-mitm-core`, `agentum-llm-filter`, `agentum-llm-domains`, `agentum-local-ca`, and `agentum-dlp`. They do **not** share request paths or transport state.

This pipeline is non-universal by design — see "Where MITM is not universal" below before you assume enforcement covers a given flow.

## End-to-end flow

The path from a TLS ClientHello on port 443 to a filtered response delivered back to the agent.

1. `GatewayProxy::handle_connection` (`crates/agentum-gateway/src/proxy.rs:~100`) accepts a TLS socket from the listener.
2. TLS unwrap via `tokio_rustls::accept` + per-host leaf cert from `agentum-local-ca`. SNI is extracted before decrypt; that SNI feeds the routing decision in step 3.
3. SNI-based destination routing (`proxy.rs:~250`). LLM provider hosts (per `agentum-llm-domains`) → MITM. Non-LLM hosts → TLS splice (no decryption).
4. The HTTP request header is parsed via `httparse`. Body is read in bounded chunks via `crates/agentum-mitm-core/src/body_filter.rs`, capped at 4 MiB (see [`ADR-0005`](../decisions/ADR-0005-body-cap-and-tls-splice.md)). Bodies larger than the cap are not buffered for inspection.
5. `detect_provider()` (`crates/agentum-llm-filter/src/provider.rs:~50`) classifies the request as OpenAI / Anthropic / Cohere / Gemini / unknown using Content-Type, request shape, and host hint.
6. **Gate 1** — body cap satisfied? If not, the request is forwarded without inspection (`ADR-0005`).
7. **Gate 2** — `PolicyEngine::evaluate` (`crates/agentum-authz/src/policy.rs:305`) is called for action `http.<method>:<host>:<path>`, with the agent_id from the client cert / JWT and the request body as context.
8. **Gate 3** — declared-tool filter (`crates/agentum-gateway/src/enforcer.rs:~400`). The request's tool definitions are checked against the agent's declared_tools list. **Unregistered devices fail-open here** — see [`ADR-0008`](../decisions/ADR-0008-device-policy-fail-open.md).
9. The request is forwarded to the upstream provider via `proxy.rs:~500` (system roots + cert validation; an HTTP/2 upstream is multiplexed via `h2_translate.rs`).
10. The response is read back. If SSE, the byte stream is fed to `feed_openai` / `feed_anthropic` (`crates/agentum-llm-filter/src/sse.rs:~150`), which parses tool_use blocks line-by-line and calls the evaluator on each.
11. On deny, the SSE filter rewrites the chunk in-place (drops the tool_use block, appends a denial notice). The DLP scanner runs in parallel on text content.
12. Audit events (`ToolUseAllowed`, `ToolUseDenied`, `DlpFinding`) are emitted to the audit pipeline (see [`AUDIT_EVENT_LIFECYCLE.md`](AUDIT_EVENT_LIFECYCLE.md)) and the (possibly rewritten) response is returned to the client. H1↔H2 translation happens at `h2_translate.rs:~200` via a body-trait adapter.

## H1 vs H2 split

- **HTTP/1.1**: `proxy.rs` is the entire path — read request, forward, filter response.
- **HTTP/2**: `h2_translate.rs` wraps the h2 frame layer; the body-trait adapter converts async-read streams to `h2::Body` (and back). HTTP/2 multiplexing means several streams share one connection — gates 1/2/3 run per-stream, not per-connection.

The H1 and H2 paths must remain in lock-step on enforcement semantics. Audit finding C1 calls out a parity gap; treat any change to one path as requiring a corresponding change to the other.

## Where MITM is not universal

Several flows look like they're enforced but aren't — and, on the endpoint plane, one flow is *more* intrusive than people assume. State these together so they don't get rediscovered one at a time. The two planes differ, so they are listed separately.

**Endpoint plane (`agentum-shield-proxy`, Tier 2 REDIRECT) — MITM by default, not LLM-only.**

- **Every hostname SNI from a non-root process is decrypted.** shield-proxy does *not* route by LLM host catalogue. `AGENTUM__INSPECTION_MODE` defaults to `mitm` (`crates/agentum-shield-proxy/src/inspection_mode.rs`): any SNI that is a DNS name is TLS-terminated with the endpoint CA and the plaintext is classified by **body shape** (`/v1/chat/completions`, `/v1/messages`, SSE `event: message_*`, MCP framing). Non-LLM bodies are forwarded unmodified — but they were decrypted inside the proxy. Netfilter scope under systemd is `meta skuid != <proxy uid>` (uid 0), so **root processes are never intercepted** and every other UID on the host is. Operator controls: `AGENTUM__INSPECTION_MODE=optin_mitm` + `AGENTUM__INSPECTION_MITM_HOSTS=<suffix,…>` (decrypt only the listed suffixes), or `passthrough` (+ `MITM_HOSTS` exceptions). Full table, cert-pinning behaviour and audit consequences: [`docs/deployment/endpoint-matrix.md` → "What shield-proxy decrypts"](../deployment/endpoint-matrix.md#linux--what-shield-proxy-decrypts-mitm-by-default).
- **Bare-IP / no-SNI passthrough.** A ClientHello whose SNI is a literal IP (or absent — the proxy then uses the original destination IP) is TLS-spliced unless the literal IP is in `MITM_HOSTS`: no decryption, no inspection, a `TlsPassthroughAllowed` audit event with SNI + upstream + `reason`. This protects cert-pinning flows (Codex device-sign via Cloudflare IPs, browser-pinned chains) but is also a deliberate, client-controlled escape hatch: a process that connects by IP is not governed.
- **Cert-pinned clients fail closed, not open.** In `mitm` mode a client that rejects the Agentum CA gets its connection dropped (`MITM failed — connection dropped`); there is no automatic fall back to splice. `optin_mitm` currently behaves as passthrough for hosts outside `MITM_HOSTS` (the try-then-fallback is not implemented).
- **UDP:443 is dropped**, so HTTP/3 cannot bypass the TCP redirect; QUIC-only clients fail rather than escape.

**Cloud gateway plane (`agentum-gateway`) — SNI-routed, LLM hosts only.**

- **Non-LLM hosts are spliced unconditionally** by the gateway's SNI routing (step 3 above, per `agentum-llm-domains`). Compliance and DLP for non-LLM SaaS egress via the *gateway* is not in v1 scope — unlike the endpoint plane above.
- **Bare-IP / unknown SNI passthrough** applies here too (TLS splice, no inspection).

**Both planes.**

- **4 MiB body cap.** Bodies larger than 4 MiB skip inspection — see [`ADR-0005`](../decisions/ADR-0005-body-cap-and-tls-splice.md). A determined exfiltration of bulk data via a single LLM request would not be caught by Gate 1.
- **H1/H2 parity gap (audit C1).** Some enforcement code lives only in the H1 path; H2 streams may bypass checks until C1 lands. Until then, do not claim H2-stream-level enforcement parity.
- **Cohere / Gemini observed-but-not-enforced (audit A1).** `provider.rs` classifies these providers and emits audit events, but the SSE filter does not yet implement provider-specific tool_use parsing for them. Tool-call denial cannot be performed on these providers in the current build.

This compound caveat is what audit "Risk A" calls out. Any external claim that "the gateway enforces X for AI traffic" must footnote this section — and any claim that "the endpoint only inspects AI traffic" is **false** under the default `mitm` mode; it must say "decrypts all hostname TLS from non-root processes and classifies by body".

## Key design choices

- **4 MiB body cap + TLS splice for non-LLM** — [`ADR-0005`](../decisions/ADR-0005-body-cap-and-tls-splice.md).
- **Multiple enforcement planes (gateway + SDK + endpoint + R22), different action shapes** — [`ADR-0006`](../decisions/ADR-0006-two-plane-parity.md) (broadened by [`ADR-0010`](../decisions/ADR-0010-enforcement-plane-taxonomy.md), N planes / one PDP). SDK uses `tool:<toolName>`, gateway uses `http.<method>:<host>:<path>`, and the canonical MCP shape is action `mcp.tool.call` on resource `mcp/{server_id}/{tool}`. Mirror logic across planes.
- **Device-policy fail-open** — [`ADR-0008`](../decisions/ADR-0008-device-policy-fail-open.md).
- **Cedar fail-CLOSED on context-parse failure** — [`ADR-0004`](../decisions/ADR-0004-cedar-fail-closed-on-context-parse.md).
- **Safe-by-default enforce posture** — [`ADR-0007`](../decisions/ADR-0007-default-deployment-posture.md). Post-D4 (landed), the gateway ships `gateway_mode: "enforce"` with `AGENTUM_DLP_ACTION_HIGH/CRITICAL=block`; `body_filter.rs` `Lazy` defaults are Block at high/critical. The old "observe (non-blocking) until D4" posture is closed.

## Common mistakes

- **Treating bare-IP traffic as "leaked through MITM".** It's spliced by design (compound risk A above).
- **Editing the H1 path without mirroring the H2 path.** Audit finding C1 — most parity bugs live exactly here.
- **Claiming H2 stream parity** before C1 is closed.
- **Assuming SSE filter covers Cohere / Gemini.** Audit finding A1 — only OpenAI and Anthropic streams are rewritten.
- **Adding inspection that requires the full body** without checking the 4 MiB cap. Bodies above the cap won't reach your code.

## See also

- [`ADR-0005`](../decisions/ADR-0005-body-cap-and-tls-splice.md), [`ADR-0006`](../decisions/ADR-0006-two-plane-parity.md), [`ADR-0007`](../decisions/ADR-0007-default-deployment-posture.md), [`ADR-0008`](../decisions/ADR-0008-device-policy-fail-open.md)
