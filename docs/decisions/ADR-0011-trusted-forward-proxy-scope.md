# ADR-0011: Trusted forward proxy is in-scope; system-wide TLS-MITM stays descoped

**Status:** Accepted (2026-05-07) — partially superseded 2026-06-12.
**Date:** 2026-05-07
**Deciders:** Agentum core team (Nikhil-Gopal-S)
**Tags:** `architecture`, `enforcement`, `proxy`, `mitm`, `scope`

> **Addendum (2026-06-12 — supersedes the descoping in this ADR):** Per the 2026-06-12 owner decision, the endpoint/EDR crates (`agentum-shield`, `agentum-shield-proxy`, `agentum-local-ca`, `agentum-injector`, `agentum-tls-probe-resolver`, `agentum-shield-tunnel-protocol`, `process_rules`/`device_process_rules`, and the eBPF consumers) are now **FIRST-CLASS in scope** and editable. The "Still descoped for v1" / "re-scope shield-proxy back in — rejected" / "refuse endpoint work" framing below is obsolete. What is retained is the **design rationale**: the forward-proxy carve-out uses a per-process, process-scoped CA (no system trust-store install) versus the endpoint shield-proxy's system-CA model — a deployment distinction, NOT a code-editing prohibition. Respect the zero-code-sharing rule (touch shared logic only via the neutral crates).

## Context


ADR-0010 introduces `P-PROXY` — a forward HTTP proxy that closes the HTTP/2 / gRPC / WebSocket / Bedrock / Realtime API gap identified in the initial architecture review. Without it, those gaps stay open and the customer-shape bundle for "Standard Node/Python on EC2 / ECS / Fargate / K8s" has no answer.

`P-PROXY` and the descoped shield-proxy share code paths in `agentum-mitm-core` (TLS-termination plumbing) but are **architecturally distinct deployments** of that code. Without an explicit carve-out, every future agent reading the cardinal rule will refuse F01 work, including legitimate uses of the shared TLS-termination crate.

This ADR draws the line.

## Decision

The cardinal rule is amended to scope-by-deployment-shape, not by-crate. Specifically:

### In scope for v1.5 (carved out by this ADR)

**P-PROXY: Trusted forward HTTP proxy with agent-process-scoped CA.** Properties:

1. **Opt-in by the agent process**, not transparent. Activated when the customer sets `HTTPS_PROXY=http://127.0.0.1:8443` (or platform-equivalent) and `NODE_EXTRA_CA_CERTS=/run/agentum/ca.pem` (or `REQUESTS_CA_BUNDLE` for Python, `SSL_CERT_FILE` for general OpenSSL, `GODEBUG=netdns=...` for Go, etc.) in *that* process's environment.
2. **CA is trusted by exactly one process tree**, not by the system trust store. There is no `update-ca-certificates` step. Other processes on the same host that did not opt in are unaffected by the CA.
3. **Listens on loopback or UDS only.** Not reachable from outside the host.
4. **No transparent redirection** (no `iptables -t nat`, no `tc`, no `eBPF cgroup connect4` redirect). The proxy is reached because the agent process opted in via env var, not because traffic was rewritten under the agent.
5. **No DNS interception.** The proxy resolves upstream hostnames itself; the agent's DNS path is unchanged.
6. May reuse `agentum-mitm-core` (TLS termination, cert minting, cipher policy). May add a new top-level crate `agentum-forward-proxy` (or similar) that depends on `agentum-mitm-core` as a library. Does **not** depend on `agentum-shield-proxy`, `agentum-injector`, `agentum-local-ca` (system-CA installation), `agentum-tls-probe-resolver`, or `agentum-shield-tunnel-protocol`.

### Still descoped for v1 (unchanged)

**System-wide TLS-MITM for endpoint enforcement.** Specifically:

- Anything that writes a CA into the system trust store of the host it runs on.
- Transparent redirection of network traffic using kernel network policy without per-process opt-in.
- The original "shield-proxy" deployment shape (laptop endpoint agent, on-by-default for every process on the host).
- Any work in `agentum-shield-proxy/`, `agentum-injector/`, `agentum-local-ca/`, `agentum-tls-probe-resolver/`, `agentum-shield-tunnel-protocol/` beyond keeping them buildable.

### Where the line lives

The architectural distinction is **the act of trusting the proxy CA**, not the act of running a proxy:

- *Per-process opt-in via env var* (P-PROXY) → in scope.
- *Host-wide trust via `update-ca-certificates` / Keychain / cert store* (descoped shield-proxy) → still out of scope.

A reasonable test for any future task: "Does the customer have to install a CA on the host trust store for this to work?" If yes, descoped. If no (the agent process opts in), in scope.

## Alternatives considered

- **Keep the all-MITM-is-descoped rule.** Rejected. Forces F01 to either (a) re-implement TLS termination in a fresh crate when usable plumbing exists in `agentum-mitm-core`, or (b) abandon HTTP/2 / gRPC / WS coverage entirely. The first wastes work; the second leaves the gap open.
- **Re-scope all of shield-proxy back in.** Rejected. The operational burden that motivated the original descoping (system trust store management, on-laptop deployment, MITM-of-everything) hasn't changed. P-PROXY captures the value (HTTP/2+gRPC+WS coverage) without inheriting that burden.
- **Use `iptables` / eBPF transparent redirect inside a K8s pod for P-PROXY.** Rejected for v1.5: opaque to the agent process (operators can't tell the proxy is there until something breaks); requires elevated capabilities; and the env-var approach is sufficient for the deployment shapes ADR-0010 targets.
- **Skip P-PROXY entirely; rely on P-FW-HOOK + P-INPROC.** Rejected. F03's per-framework hook has the same combinatoric maintenance cost as the per-provider parsers in P-INPROC, and it doesn't catch tool calls that bypass the framework's tool registry (e.g., a code-interpreter tool that issues `fetch` directly). P-PROXY catches those because it sits on the wire.

## Consequences

- F01 (`P-PROXY` implementation) is unblocked.
- Reviewers of forward-proxy work check the "no system CA install" property as a hard gate.
- `agentum-mitm-core` becomes a library dependency for `P-PROXY`; this re-elevates its maintenance status from "frozen, kept buildable" to "actively maintained for the P-PROXY use case." Other shield-proxy crates remain frozen.
- Customer documentation must explain the env-var opt-in clearly. There is no transparent magic; the operator must wire the agent process's env explicitly. That cost is intentional — it's what keeps the carve-out narrow.

## Assumptions flagged for review

- **A1 (verifiable in code, not yet verified here):** `agentum-mitm-core` is structured such that it can be used as a library by a new `agentum-forward-proxy` crate without dragging in `agentum-shield-proxy`. If this is not true today, F01's first step is the refactor that makes it true. Confirm in F01's "Files to touch" pass.
- **A2:** The env-var opt-in is acceptable to enterprise security review. Some orgs will object that "agent code can `delete process.env.HTTPS_PROXY` to bypass." That is true and the same realm-bypass the in-process SDK has — P-PROXY's value is closing the *protocol* gap, not the *adversarial-agent* gap. The latter requires P-PROVIDER or P-EBPF-OBS, both also in ADR-0010.
- **A3:** No customer in v1.5 needs the system-trust-store deployment shape badly enough to re-open the larger descoping. If a customer demand emerges, that's a separate ADR-0012, not a quiet expansion of this one.
