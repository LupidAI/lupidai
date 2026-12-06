# Agentum System Map

Single-page entry point for understanding what's where. For deeper architecture, see `docs/architecture/`. For decisions and rationale, see `docs/decisions/`.

## Top-level layout

```
agentum/
├── Cargo.toml                # Rust workspace root (36 members)
├── Makefile                  # Canonical build/test/migrate entrypoints
├── agentum-cli/              # CLI binary; not under crates/
├── crates/                   # Rust workspace crates
├── sdk/                      # Multi-language SDKs (TS is primary; rest are maintenance)
│   ├── typescript/           # Primary SDK (npm, Jest, tsup)
│   ├── python/               # Legacy
│   └── {go,ruby,java,dotnet,swift,php,kotlin,dart,cpp,powershell,agentum_sdk_ex}/
├── frontend/                 # Next.js 16 + React 19
├── migrations/               # sqlx forward-only migrations (NNN_description.sql)
├── policies/                 # Cedar policy templates + per-tenant `.cedar` files
├── docs/
│   ├── architecture/         # Cross-cutting deep-dives (you are here)
│   ├── decisions/            # ADRs (the deliberate-design-choice log)
│   └── …                     # api/, compliance/, runbooks/, security/, etc.
└── deploy/, infra/, demo/    # Deployment & demo assets
```

## Rust workspace (`crates/` + `agentum-cli/`)

| Crate | Purpose | Entry point | LOC | Depends on (in-repo) | Used by (in-repo) |
| --- | --- | --- | --- | --- | --- |
| **Core foundation** ||||||
| `agentum-core` | Errors, shared models, tier limits, DB pool init | `crates/agentum-core/src/lib.rs:14` | 4,043 | — | (most crates) |
| `agentum-identity` | JWT signing, credential encryption, agent registry | `crates/agentum-identity/src/registry.rs` | 3,227 | core | authn, api, audit, vault, mcp, lifecycle |
| `agentum-cache` | JWT revocation cache (Redis + Moka), route cache | `crates/agentum-cache/src/jwt_cache.rs` | 432 | core | api |
| `agentum-scylla` | Scylla session store + pool | `crates/agentum-scylla/src/lib.rs` | 694 | core | api |
| **Authentication & policy** ||||||
| `agentum-authn` | JWT verification, blocklist, sessions, delegation | `crates/agentum-authn/src/verifier.rs` | 3,045 | core, identity | api, gateway, mcp, lifecycle |
| `agentum-authz` | Cedar PolicyEngine, decision cache, HITL, classifier, ADR-0009 PolicyStore (Pg/Memory) | `crates/agentum-authz/src/policy.rs:510` (PolicyEngine struct) | 3,502+ | core | api, gateway, mcp |
| `agentum-policy-dsl` | YAML → Cedar transpiler | `crates/agentum-policy-dsl/src/lib.rs` | 3,829 | — | api |
| `agentum-policy-bundle` | Pull/verify/unpack signed policy bundles | `crates/agentum-policy-bundle/src/loader.rs` | 805 | — | api, shield |
| **Audit & compliance** ||||||
| `agentum-audit` | Audit pipeline, ClickHouse store, FlightRecorder, integrity, erasure, retention | `crates/agentum-audit/src/store.rs` | 14,832 | core, identity | api, mcp, lifecycle, vault, shield, shield-proxy, mitm-core, dlp |
| `agentum-compliance` | Compliance template engine, validators | `crates/agentum-compliance/src/lib.rs` | 669 | audit | api |
| **Lifecycle & ops** ||||||
| `agentum-lifecycle` | Agent state, credential rotation, kill switch, SIEM dispatch | `crates/agentum-lifecycle/src/state_machine.rs` | 4,209 | core, identity, authn, audit | api, cli |
| `agentum-vault` | Secret resolution (Azure KV / AWS SM / Postgres / static) | `crates/agentum-vault/src/lib.rs` | 2,174 | core, identity, audit | api, mcp |
| **Gateway & MITM** ||||||
| `agentum-gateway` | Cloud MITM proxy (TLS terminate, policy enforce, LLM filter) | `crates/agentum-gateway/src/proxy.rs` | 12,521 | core, identity, authn, authz, audit, vault, llm-filter, mitm-core, local-ca, llm-domains, ebpf-common | cli, integration-tests |
| `agentum-shield-proxy` | Endpoint MITM (eBPF-redirected loopback TCP) | `crates/agentum-shield-proxy/src/main.rs` | 2,761 | audit, mitm-core, local-ca, llm-filter, llm-domains, pdp | (binary) |
| `agentum-pdp` | Local PDP sidecar (Cedar) for endpoint deployment | `crates/agentum-pdp/src/lib.rs` | 2,346 | — | shield, shield-proxy |
| `agentum-mitm-core` | Generic MITM body parser, `MitmContext` trait | `crates/agentum-mitm-core/src/lib.rs` | 2,368 | local-ca, llm-domains, llm-filter, audit, dlp | gateway, shield-proxy, mcp |
| `agentum-llm-filter` | Provider detect, SSE rewriter, tool-arg blocklist | `crates/agentum-llm-filter/src/sse.rs` | 4,066 | audit | gateway, shield-proxy, mcp, mitm-core |
| `agentum-dlp` | Regex/AC classifiers, redaction, blake3 content hash | `crates/agentum-dlp/src/lib.rs` | 1,173 | audit | gateway, shield-proxy, mitm-core |
| `agentum-local-ca` | MITM CA — per-host TLS leaf cert issuance + cache | `crates/agentum-local-ca/src/lib.rs` | 349 | core | gateway, shield-proxy, mitm-core |
| `agentum-llm-domains` | Hostname classifier (LLM API endpoints) | `crates/agentum-llm-domains/src/lib.rs` | 393 | — | gateway, shield-proxy, shield |
| **Endpoint & eBPF** ||||||
| `agentum-shield` | Endpoint agent (uprobe runtime, netfilter, TUI) | `crates/agentum-shield/src/uprobe_runtime.rs` | 17,297 | llm-domains, mitm-core, llm-filter, dlp, local-ca, audit, pdp, tls-probe-resolver, ebpf-uprobe-common | (E2E test target) |
| `agentum-ebpf-common` | Shared types for kernel BPF program ↔ userspace | `crates/agentum-ebpf-common/src/lib.rs` | 125 | — | gateway |
| `agentum-ebpf-uprobe-common` | Shared types for uprobe BPF ↔ Shield consumer | `crates/agentum-ebpf-uprobe-common/src/lib.rs` | 302 | — | shield |
| `agentum-tls-probe-resolver` | ELF parser — resolve `SSL_write`/`SSL_read` offsets | `crates/agentum-tls-probe-resolver/src/lib.rs` | 1,782 | — | shield |
| **API & SDK** ||||||
| `agentum-api` | Central REST API (agents, policies, audit, tenants) | `crates/agentum-api/src/state.rs:67` (audit_store field) / `:680` (ClickHouse impl) | 56,492+ | (almost everything) | cli, integration-tests |
| `agentum-mcp` | MCP gateway + DLP on prompts/responses | `crates/agentum-mcp/src/gateway.rs` | 5,575 | core, authn, authz, audit, identity, vault, mitm-core, llm-filter | api, cli |
| `agentum-sdk` | Rust SDK client (HTTP wrapper) | `crates/agentum-sdk/src/lib.rs` | 1,874 | core | cli, integration-tests |
| **Supporting** ||||||
| `agentum-cli` | `agentum` binary + sub-binaries; spawns API/gateway; runs migrations (`lupid` is the product-brand alias for the same binary) | `agentum-cli/src/main.rs:296` (DB pool) | 4,783 | core, sdk, api, gateway, mcp, authn, authz, identity, audit, vault | (top-level) |
| `agentum-injector` | K8s MutatingAdmissionWebhook — inject shield sidecar | `crates/agentum-injector/src/lib.rs` | 563 | — | (K8s deployment) |
| `agentum-shield-tunnel-protocol` | JSON-RPC wire types for macOS/Windows tunnel helpers | `crates/agentum-shield-tunnel-protocol/src/lib.rs` | 652 | — | shield |
| `agentum-integration-tests` | Workspace E2E tests (dev-dep only) | `crates/agentum-integration-tests/tests/` | — | (all major crates) | — |

**Out-of-workspace** (cross-compile to `bpfel-unknown-none`): `agentum-ebpf/`, `agentum-ebpf-uprobe/`. Do not add these to the workspace.

## TypeScript SDK (`sdk/typescript/src/`)

| Module | Purpose | Entry point | Notable |
| --- | --- | --- | --- |
| `init.ts` | Idempotent autopatch installer; reads env, dynamically loads SDKs | `sdk/typescript/src/init.ts:118` | Returns singleton `AgentumRuntime`; safe to call multiple times |
| `client.ts` | Manual (non-autopatch) session + policy eval | `sdk/typescript/src/client.ts` | `AgentumClient.connect()` for explicit usage |
| `instrumentation/openai-patch.ts` | Patch `OpenAI.chat.completions.create()` | `:26` (install), `:140` (post-flight rewrite) | Idempotent via `Symbol.for("agentum.openai.patched")` |
| `instrumentation/anthropic-patch.ts` | Patch `Anthropic.messages.create()` | `:31` | Same post-flight contract as OpenAI |
| `instrumentation/fetch-interceptor.ts` | Wrap `globalThis.fetch` for raw HTTP LLM calls | `:40` | `Proxy`-based; IN_FLIGHT coalescing |
| `instrumentation/node-http-interceptor.ts` | Patch `http.request`/`https.request` (CJS path) | `:63` | CJS-only |
| `instrumentation/mcp-stdio-patch.ts` | Patch MCP stdio transport | — | Tool names namespaced with server name |
| `instrumentation/context.ts` | `AsyncLocalStorage` for session context | — | `withAgentumContext()`; lets interceptors retrieve session without parameter |
| `instrumentation/host-registry.ts` | Map hostname → LLM provider | `:50` (`classify`) | Seed list + `addLlmHosts()` for operator extension |
| `instrumentation/wire-parsers.ts` | Extract / rewrite tool-calls per provider | — | Provider-specific envelope parsing |
| `evaluation/cedar-client.ts` | HTTP client to gateway `/sdk/evaluate` | `:45` (`evaluate`) | 200 ms default timeout; **fail-CLOSED** on transport timeout |
| `frameworks/langchain.ts` | LangChain integration + `enforceAllTools` second plane | `:378` | Composes with autopatch (both can run simultaneously) |
| `frameworks/{vercel-ai,openai,express,nextjs}` | Framework-specific wrappers | — | All apply post-flight deny semantics |

**Total LOC:** ~18,437 (instrumentation/ ~6,000; frameworks/ ~3,000; client/session/init/admin ~4,000; types ~5,000; evaluation/ ~500).

## Other SDKs (maintenance mode)

`sdk/python/`, `sdk/go/`, `sdk/ruby/`, `sdk/java/`, `sdk/dotnet/`, `sdk/swift/`, `sdk/php/`, `sdk/kotlin/`, `sdk/dart/`, `sdk/cpp/`, `sdk/powershell/`, `sdk/agentum_sdk_ex/` (Elixir) are in **maintenance mode for v1**. Do not extend them or accept feature work without an explicit ticket. Bug fixes and security patches only. The TypeScript SDK is the reference implementation; behavioral parity flows TS → others, never the reverse.

## Where things live (cheat sheet)

| Thing | Location |
| --- | --- |
| DB migrations | `./migrations/` (NOT `crates/*/migrations/`); flat, append-only `NNN_description.sql` |
| Cedar policy templates | `./policies/templates/` |
| Cedar per-tenant policies | `./policies/<tenant>/<agent>.cedar` |
| Frontend (separate concerns) | `./frontend/` |
| This system map | `./docs/architecture/SYSTEM_MAP.md` |
| Decisions log (ADRs) | `./docs/decisions/` |
| Architecture deep-dives | `./docs/architecture/` |
| Build entrypoints | `Makefile` (Rust), `sdk/typescript/package.json` (TS) |
| Dev API server | `make dev` (port 7071) |
| Migrate | `make migrate` |

## Workspaces / Projects / Groups (console organizational layer)

The operator-facing org hierarchy below `Tenant` and above `Agent`: **Workspace** (sovereign business-unit container) → **Project** (1:1 with an agent; owns its audit/alerts/sessions/add-ons) → **Group** (tenant-scoped member set, granted roles via `role_grants`). A Rust-const **add-on registry** toggles features per tenant/workspace/project (effective = `project ∪ workspace ∪ tenant ∪ catalog-default`). Cedar is unchanged — this is console RBAC only, sharing just `tenant_id` with the agent-governance plane.

| Where | Path |
| --- | --- |
| Decision record (umbrella) | [`ADR-0021`](../decisions/ADR-0021-workspaces-projects-groups.md) (narrow follow-ons: ADR-0018/0019/0020) |
| RBAC middleware | `crates/agentum-api/src/middleware/scope_access.rs` (reads `role_grants`) |
| Routes | `crates/agentum-api/src/routes/{workspaces,projects,groups,addons,search}.rs` |
| Add-on catalog + resolver | `crates/agentum-core/src/addons/{catalog,resolver}.rs` |
| Migrations | `107_workspaces.sql` … `116_alerts_workspace_project.sql` (+ `122..131`) |
| Frontend | `frontend/app/(dashboard)/workspaces/[ws]/projects/[p]/*`, `/tenant/*`, `/integrations/*` |

## Cross-cutting flows

| Flow | Deep-dive |
| --- | --- |
| SDK end-to-end tool-call evaluation | [`SDK_ENFORCEMENT_MODEL.md`](SDK_ENFORCEMENT_MODEL.md) |
| Gateway MITM pipeline (H1 + H2) | [`MITM_PIPELINE.md`](MITM_PIPELINE.md) |
| Cedar policy lifecycle (write → reload → evaluate → cache) | [`CEDAR_POLICY_LIFECYCLE.md`](CEDAR_POLICY_LIFECYCLE.md) |
| Audit event lifecycle (emit → ship → store → broadcast) | [`AUDIT_EVENT_LIFECYCLE.md`](AUDIT_EVENT_LIFECYCLE.md) |

## Where the audit hot spots cluster

These are the files most-touched by the v1 audit findings — start here when investigating cross-cutting issues:

- **SDK enforcement plane**: `sdk/typescript/src/instrumentation/` (A1–A5 cluster)
- **Cedar engine + reload**: `crates/agentum-authz/src/policy.rs` (B3, D2)
- **Gateway MITM body filter** / **SSE response filter** — endpoint/EDR plane is first-class in scope; `body_filter.rs` and shield-proxy are active development targets.
- **Body-filter defaults posture (config only)**: `crates/agentum-mitm-core/src/body_filter.rs` (D4 — defaults flip; the body filter itself is not under active development)
- **Agent suspend / JWT lifecycle**: `crates/agentum-api/src/routes/agents.rs:774` (B2)
- **Audit pipeline + FlightRecorder**: `crates/agentum-audit/src/flight_recorder.rs`, `crates/agentum-audit/src/store.rs` (D3)
- **DB pool config**: `agentum-cli/src/main.rs:296-304, :350-358` (D1)
