# The Agentum Engine — agent-side architecture

> **Agentum Engine** = the collective name for *everything that runs on the agent's side* of a
> deployment: in the agent's own codebase (the SDK), as a co-located sidecar (the local PDP + R22
> LLM proxy), or on the agent's VM/VPC (the endpoint daemon + TLS-MITM proxy). It pairs with the
> **central plane** (the multi-tenant SaaS / control plane: API, gateway, MCP, authz, identity,
> vault, lifecycle, revisions). This doc is the single map of what the engine is, where each piece
> runs, and how it talks to central. Grounded in code (anchors inline), 2026-06-17.

The cardinal split: **central decides *what the policy is*; the agent-side engine *enforces it
locally*.** Central never sits in the request hot path — every authorization decision is computed
agent-side from a pushed contract (the **EnforcementBundle**), so enforcement survives a central
outage and adds no per-call network hop.

---

## 1. The three deployment shapes

A given agent uses **one or more** of these, depending on how much you can change the agent:

| Shape | What it is | Where it runs | When you use it | Code-change to the agent? |
|---|---|---|---|---|
| **A — SDK autopatch (in-process)** | `@lupid/sdk` patches the agent's LLM/MCP clients in-process | inside the agent process | you can add an `init()` call (1 line) to the agent codebase | yes — `import + init()` |
| **B — Engine sidecar (PDP + R22)** | `agentum-pdp` binary: local Cedar PDP (`/v1/authorize`) **+** R22 LLM reverse-proxy (`:7081`) | co-located sidecar in the agent's VPC/host | zero-code governance: repoint the agent's LLM base-URL to R22; SDK (if present) calls the PDP | no (R22) / minimal (SDK→PDP) |
| **C — Endpoint plane (on-VM)** | `agentum-shield` daemon + `agentum-shield-proxy` (TLS MITM) + local-CA | on the agent's VM/host (root) | you can't touch the app at all — govern at the network/TLS layer | none — transparent TLS interception |

All three enforce the **same Cedar policy** delivered in the **same bundle contract**. They differ only
in *where they intercept* (in-process call / repointed LLM URL / transparent TLS).

```
            ┌──────────────────────────── CENTRAL PLANE (SaaS control plane) ─────────────────────────────┐
            │  agentum-api · agentum-gateway · agentum-mcp · agentum-authz · agentum-authn · agentum-       │
            │  identity · agentum-vault · agentum-lifecycle · agentum-revisions · agentum-compliance        │
            │  Postgres (cedar_policies, agent_schemas, …) · ClickHouse (audit) · Scylla (sessions/leases)  │
            └───────▲───────────────────────────▲───────────────────────────────▲────────────▲────────────┘
        bundle pull │ (GET …/bundle)    SSE push │ (/policy/stream)   audit batch │   register │  HITL/vault
        + SSE       │                            │                                │            │
   ┌────────────────┼────────────────┐  ┌────────┼───────────────┐   ┌───────────┼────────────┼────────────┐
   │  SHAPE A: agent process         │  │ SHAPE B: engine sidecar │   │ SHAPE C: agent VM (root)              │
   │  ┌───────────────────────────┐  │  │ ┌─────────────────────┐ │   │ ┌──────────────┐  ┌─────────────────┐│
   │  │ @lupid/sdk  (init())      │  │  │ │ agentum-pdp         │ │   │ │ agentum-     │  │ agentum-shield- ││
   │  │  • fetch/undici/node:http │  │  │ │  • LocalEngine      │ │   │ │ shield       │  │ proxy (TLS MITM)││
   │  │    interceptors           │──┼──┼▶│    (Cedar, sync)    │ │   │ │ (daemon:     │  │  • SNI peek     ││
   │  │  • OpenAI/Anthropic/…     │  │  │ │  • /v1/authorize    │ │   │ │  uprobes,    │  │  • leaf certs   ││
   │  │    MCP stdio/http patch   │  │  │ │  • PolicySyncer     │ │   │ │  exec gate,  │  │  • DLP + Cedar  ││
   │  │  • cedar-client           │  │  │ │  • SSE subscriber   │ │   │ │  netfilter)  │  │  (embeds        ││
   │  │  • dimension + PII        │  │  │ │ ┌─────────────────┐ │ │   │ │  embeds      │  │   LocalEngine)  ││
   │  │    pipelines              │  │  │ │ │ R22 LLM proxy   │ │ │   │ │  LocalEngine │  └─────────────────┘│
   │  └───────────────────────────┘  │  │ │ │ :7081 /proxy/…  │◀┼─┼── agent's LLM base-url repointed here    │
   │     PDP-first, central-fallback  │  │ │ └─────────────────┘ │ │   │ └──────────────┘   local-CA: /var/lib/│
   │                                  │  │ └─────────────────────┘ │   │                     agentum/certs    │
   └──────────────────────────────────┘  └─────────────────────────┘   └───────────────────────────────────┘
```

---

## 2. The EnforcementBundle — the one contract

Everything dynamic that the agent-side enforcers need is **pre-resolved centrally** and shipped as a
single JSON `EnforcementBundle` (`crates/agentum-pdp/src/state.rs` `EnforcementBundle`). The cardinal
invariant (L01–L03): **the agent-side PDP has NO database pool** — `LocalEngine::authorize_with_context`
is *synchronous* Cedar eval against an `ArcSwap`ped bundle. Central does every lookup; the bundle is
the contract.

The bundle carries:
- **Cedar policy text** + `policy_hash` (compiled from the agent's manifest, centrally).
- `capabilities` + `effective_capabilities_by_scope` + `scoping_dimension` (S1/S3 — projected into Cedar's `principal.capabilities` `Set<String>`).
- `declared_tools`, `argument_blocklist`.
- `agent_status` (active/suspended/…), `hitl_grants`.
- `enabled_addons` (which paid features are on).
- **MCP:** `mcp_servers`, `tool_to_server`, `mcp_server_access` (granted names), `mcp_granted_server_ids`, **`mcp_granted_tools`** (server_id→allowed tools), `mcp_fence_enabled`, `mcp_aliases` — the MCP-REDESIGN canonical-identity + grant-driven fence inputs.
- `workspace_id`/`project_id` (audit scope).

`EnforcementBundle::content_hash()` covers all policy-relevant fields, so a capability/grant change
with byte-identical Cedar text still bumps the generation and flushes the decision cache.

**How the bundle reaches the agent (`crates/agentum-pdp/src/sync.rs`):**
- **Pull** (correctness backstop, every ~60s + on demand): `GET /api/v1/service/policies/{agent_id}/bundle` (service-principal HMAC, `AGENTUM_SERVICE_SECRET_HEX`) or the legacy `GET /api/v1/policies/{agent_id}?bundle=true` (operator HMAC).
- **Push** (low latency): a long-lived SSE subscription to `GET /api/v1/policy/stream`. Events (`policy`, `schema_changed`, `capability_effective_set_changed`, `capability_set_invalidate_all_scopes`, `agent_suspended`, `agent_activated`, `hitl_grant`) trigger `sync_now()` or mutate engine state directly. SSE is best-effort; the poll loop is the backstop.
- **Disk cache:** the full bundle is AES-256-GCM encrypted and persisted (`PDP_POLICY_CACHE_DIR`), so the engine cold-starts capability-aware and offline.

**Central-side invalidation pipeline:** Cedar/manifest write → `cedar_policies` row → `pg_notify('agentum_policy_reload')` → `policy_reload_bridge.rs` LISTEN → `UrgentEvent` on the SSE broadcast channel → subscribers → `sync_now()` → bundle refetch.

---

## 3. Shape A — the SDK (in the agent codebase)

`sdk/typescript/` — embedded in the agent process; `init()` (`src/init.ts`) is the one entry point.

- **Bootstrap:** discover manifest (`*.lupid.yaml`) → `POST /api/v1/sdk/register` (idempotent on `(tenant, name)` → `agentId`/`tenantId`) → fetch live schema → compile PII pipeline → wire the PDP (if `AGENTUM_PDP_URL` set) → install interceptors → open SSE streams.
- **Autopatch plane:** `fetch`/`undici`/`node:http` interceptors + OpenAI/Anthropic prototype patches + MCP stdio/http patches. Catches every LLM/MCP egress regardless of client lib.
- **Decision client** (`src/evaluation/cedar-client.ts`): ordered chain — local suspend fast-path → HITL grant cache → decision LRU → **local PDP** (`POST {pdpUrl}/v1/authorize`, 401 ⇒ fail-CLOSED, no fallback) → **central fallback** (`POST /api/v1/sdk/evaluate-tool-call`). The SDK **never pulls the bundle** — it asks the PDP/central for a *decision*; the addon snapshot rides back on the PDP response.
- **Identity / dimensions:** `withAgentumContext({dimensions})` + an AsyncLocalStorage chain resolves identity-schema dimensions (context/header/derived/enrichment), masked by the **PII pipeline** (`pii/pipeline.ts`) before any audit event leaves the process. Keys never leave the agent.
- **Vault:** `agentum://SECRET/<lease>` placeholders in outbound headers resolve via `POST /api/v1/vault/resolve` (skipped when R22 is configured — R22 resolves server-side so plaintext never enters the agent).

---

## 4. Shape B — the engine sidecar (`agentum-pdp`)

One Rust binary, **two faces**, sharing one `Arc<LocalEngine>`:

1. **Local PDP authorization server** (`src/server.rs`): default **UDS** at `/run/agentum/pdp.sock` with **peer-cred** auth (uid allow-list); TCP is opt-in (`PDP_ALLOW_TCP=1` + bearer token). Routes: `/v1/authorize`, `/v1/authorize/batch` (rayon parallel), `/v1/health`, `/v1/sync`. There is deliberately no local HITL grant route: approvals reach the PDP only from central, over its authenticated SSE stream (`hitl_grant`) or the bundle's `hitl_grants` catch-up, so the agent can't approve its own hold. Always HTTP 200; the `decision` field carries allow/deny. This is what Shape-A SDKs call.
2. **R22 LLM reverse-proxy** (`src/proxy.rs`): `ANY /proxy/{provider}/*rest` on **loopback only** (`127.0.0.1:7081`, ADR-0011). Agents repoint their LLM base-URL here. Pre-flight Cedar (`llm:chat.completion`) can block the whole request; **Gate-2** filters the response SSE per tool-call (the canonical **`mcp.tool.call` + `mcp/{server_id}/{tool}` fence** lives here — strips denied tool calls); Gate-3 redacts arguments; vault placeholders resolved server-side; HITL holds. This is the **zero-code** path (proven live with LobeChat→DeepSeek).

It pulls the bundle + SSE from central (§2), ships audit async (`audit_shipper.rs` → `/api/v1/audit/ingest/batch`), and posts HITL requests (`hitl_client.rs`). **No Postgres.**

**Production:** runs as a sidecar in the agent's VPC (a co-located container/process). Needs `AGENTUM_URL`, `AGENTUM_AGENT_ID`, `AGENTUM_SERVICE_SECRET_HEX` (bundle pull), `PDP_PROXY_LISTEN` (enable R22), `AGENTUM_AUDIT_API_KEY` (audit). It's the agent's local control point — the central plane can go away and enforcement continues on the last-good (disk-cached) bundle.

**Signed agent identity.** R22 reads the caller's end-user identity from the `X-Agentum-*` request headers (session/user/tier/customer/end-user/dimensions) and trusts them by default (loopback bind, ADR-0011 — the governed agent is trusted to attest its own users). For **multi-workload / shared-host** deployments where an untrusted co-located process could `curl` the loopback port and spoof any `customer_id`, R22 supports opt-in zero-trust: set `PDP_REQUIRE_SIGNED_IDENTITY=1` and every proxied request must carry `X-Agentum-Identity-Sig` — an HMAC-SHA256 (hex) over a FROZEN v1 canonical claims string (`agentum-identity-v1\nsession_id=…\nuser_id=…\nuser_tier=…\ncustomer_id=…\nend_user_id=…\ndimensions=<raw x-agentum-dimensions verbatim>`) keyed by `AGENTUM_SERVICE_SECRET_HEX`; missing/invalid → 401 fail-CLOSED. The Shape-A **SDK produces this signature** (`sdk/typescript/src/instrumentation/identity-signer.ts`): it signs the FINAL merged outbound headers at the undici + `node:http` R22 inject sites, keyed by `AGENTUM_IDENTITY_SIGNING_SECRET_HEX` (fallback `AGENTUM_SERVICE_SECRET_HEX`, so signer and verifier share the same key). Signing is **default-ON** when `AGENTUM_PDP_PROXY_URL` is non-loopback and a key is present, **OFF** on loopback (back-compat), forced ON by `AGENTUM_SIGN_IDENTITY=1`. R22 strips/ignores the sig when its own verification is off, so default-ON signing is safe. Roll out signer-first (agents adopt the signature) before flipping `PDP_REQUIRE_SIGNED_IDENTITY=1`. The canonical string is v1-frozen — a v2 requires an explicit domain-separation prefix bump, never a field add under v1.

---

## 5. Shape C — the endpoint plane (on the agent VM)

For agents you can't instrument at all — govern at the OS/TLS layer (all in the agent's VPC/VM, root):

- **`agentum-shield`** (daemon): installs the local-CA root into the OS trust store; sets up eBPF/iptables REDIRECT (LLM egress → `:7080`); uprobe pipeline + exec gate (process_rules / EDR); heartbeat; supervises shield-proxy; pulls a **signed** policy manifest (`GET /api/v1/policy/manifest`, Ed25519-verified) carrying Cedar + process rules. **Embeds `LocalEngine`** from `agentum-pdp`.
- **`agentum-shield-proxy`** (TLS MITM): receives redirected TCP, peeks SNI → Passthrough (non-LLM) or MITM (LLM); issues per-host leaf certs from the local-CA; decrypts → DLP + Cedar (embedded `LocalEngine`) → re-encrypts upstream. Pulls the `?bundle=true` bundle into its own engine.
- **`agentum-local-ca`**: the **single** CA source of truth at `/var/lib/agentum/certs/ca.crt` — the shield publishes it to the OS trust store; it is **never** fetched from the cloud gateway.

Endpoint crates share **zero code** with cloud crates — touch-points only via neutral crates
(`agentum-mitm-core`, `agentum-audit`, `agentum-core`, `agentum-local-ca`, `agentum-policy-bundle`).
`agentum-pdp` is a **library** here (linked by both shield and shield-proxy) and a standalone binary in Shape B.

---

## 6. Crate map — which plane each runs in

| Plane | Crates |
|---|---|
| **Central (SaaS control plane)** | `agentum-api`, `agentum-gateway`, `agentum-authz`, `agentum-authn`, `agentum-identity`, `agentum-mcp`, `agentum-vault`, `agentum-lifecycle`, `agentum-compliance`, `agentum-revisions`, `agentum-scylla` |
| **Agent — sidecar (VPC)** | `agentum-pdp` (PDP + R22) |
| **Agent — on-VM (endpoint)** | `agentum-shield`, `agentum-shield-proxy`, `agentum-local-ca`, `agentum-injector`, `agentum-tls-probe-resolver` |
| **Agent — in-codebase** | `sdk/typescript`, `sdk/react` |
| **Neutral (shared both planes; the ONLY cloud↔endpoint touch-points)** | `agentum-core`, `agentum-audit`, `agentum-mitm-core`, `agentum-llm-filter`, `agentum-llm-domains`, `agentum-dlp`, `agentum-local-ca`, `agentum-policy-bundle`, `agentum-policy-dsl` |

---

## 7. Manifest / identity-schema / capabilities — central authoring, agent enforcement

These are **authored + compiled centrally**, never shipped to the agent as source:

- **Manifest + Revisions** (`agentum-revisions`): `lupid revision push` → `POST /api/v1/revisions` → state machine (proposed→…→live) → `apply.rs` compiles the manifest YAML to **Cedar** (`agentum_manifest::emit_cedar`) → writes `cedar_policies` → NOTIFY/SSE. The agent never sees the manifest format — only the compiled Cedar in the bundle.
- **Identity schema (S1):** declared in the manifest, stored in `agent_schemas`, applied to ClickHouse. The bundle carries the *derived* `scoping_dimension` + `effective_capabilities_by_scope`. At runtime the SDK resolves dimension *values* (`withAgentumContext`) and threads them into the decision; the PDP projects the per-scope capability set into Cedar.
- **Capability toggles (S3):** `PATCH /api/v1/capabilities/:id/toggle` → `customer_effective_capabilities` → `pg_notify` → SSE `capability_effective_set_changed` → PDP `sync_now()` → refreshed bundle.

---

## 8. Agent ↔ central data flows (summary)

| Flow | Endpoint | Direction | Auth |
|---|---|---|---|
| Register | `POST /api/v1/sdk/register` (SDK) / device enroll (shield) | agent → central | `X-Api-Key` / enroll |
| Bundle pull | `GET /api/v1/service/policies/{id}/bundle` or `…?bundle=true` | agent → central | service / operator HMAC |
| Signed manifest (endpoint) | `GET /api/v1/policy/manifest` (Ed25519) | agent → central | ETag + signature |
| Live schema (SDK) | `GET /api/v1/agents/{id}/schema` | agent → central | `X-Api-Key` |
| Invalidation push | `GET /api/v1/policy/stream` (SSE) | central → agent | operator HMAC, tenant-scoped |
| Decision (SDK→PDP) | `POST {pdpUrl}/v1/authorize` | agent → local PDP | peer-cred (UDS) / bearer (TCP) |
| Decision (SDK→central fallback) | `POST /api/v1/sdk/evaluate-tool-call` | agent → central | `X-Api-Key` |
| Audit | `POST /api/v1/audit/ingest[/batch]` | agent → central | `X-Api-Key` + freshness |
| Vault resolve | `POST /api/v1/vault/resolve` | agent → central | HMAC / `X-Api-Key` |
| HITL request | `POST /api/v1/hitl/request` (+ `hitl_grant` SSE back) | agent ↔ central | operator HMAC |

---

## 9. Invariants to preserve

1. **The bundle is the only contract.** The PDP has no DB pool; never add one. New dynamic state ⇒ pre-resolve centrally + ship in the bundle (+ in `content_hash`).
2. **PDP-first, no central fallback on 401** (SDK) — that 401 is the security boundary.
3. **Fail-CLOSED** by default (SDK deny-on-error; fence deny-on-unresolved-server when `mcp_fence_enabled`).
4. **One canonical MCP vocabulary** across all enforcement planes: action `mcp.tool.call`, resource `mcp/{server_id}/{tool}`; the grant's `allowed_tools` is the tool-level policy.
5. **Zero code sharing** cloud↔endpoint; touch only via neutral crates.
6. **Local-CA is the single CA source** at `/var/lib/agentum/certs/`; never fetched from the cloud.
7. **PII masking runs in-process** before any audit leaves the agent; keys never leave.

---

## Appendix — the `docker compose build` / host `target/` note

Observed once: after `docker compose build`, the host `target/debug/agentum-pdp` was gone (forcing a
PDP rebuild). Investigation (this host = **Docker Desktop**, containerd snapshotter):

- The wipe was **intermittent** (a later build did *not* repeat it), and on Docker Desktop BuildKit
  cache mounts live in the VM, **not** the host bind — so `docker compose build` does **not**
  deterministically wipe host `target/`. The most likely cause of the one-off was VM disk pressure /
  an external event, **not** the build. (The agent's OrbStack-virtiofs-writeback theory does not apply
  to Docker Desktop.)
- A **real** inefficiency *was* confirmed + fixed: `Dockerfile` and `crates/agentum-pdp/Dockerfile`
  both used an **un-`id`'d** `--mount=type=cache,target=/src/target` — so the two Rust builds shared
  one `sharing=locked` cache volume and serialized / evicted each other's artifacts. Fixed by giving
  each its own cache id (`agentum-target` / `agentum-pdp-target`) — faster, non-thrashing rebuilds.
- **Workaround if the host `target/` ever vanishes after a build:** `cargo build -p agentum-pdp
  --bin agentum-pdp` (incremental, fast) and relaunch the PDP via its **absolute** binary path (the
  shell cwd resets between commands).
