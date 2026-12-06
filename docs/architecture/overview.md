# Architecture Overview

> **⚠️ STALENESS (2026-06-18):** Legacy pre-R22 overview. There are now **three** enforcement planes (SDK in-process, the R22 LLM reverse proxy on `:7081`, and the endpoint/MITM plane) — `:7081` (R22) is distinct from `:7070` (forward proxy). Postgres now has 195 forward-only migrations (the "21 tables" box below is long stale). For the current authoritative architecture read [`AGENTUM_ENGINE.md`](AGENTUM_ENGINE.md) and [`SYSTEM_MAP.md`](SYSTEM_MAP.md). Retained as legacy reference.

Agentum is an **Agentic IAM Control Plane** — a security infrastructure layer designed specifically for AI agents. Unlike traditional IAM (built for human users), Agentum handles the unique challenges of AI agents: spawning thousands of requests per minute, inability to complete MFA challenges, dynamic child agent creation, and unpredictable resource access patterns.

---

## The Problem Agentum Solves

| Challenge | Human IAM | Agentum |
|---|---|---|
| Authentication | Password + MFA | Ed25519 cryptographic keypair per agent |
| Session duration | 8-hour working day | Configurable TTL, auto-rotated |
| Request volume | Hundreds/day | Thousands/minute |
| Identity verification | Login page | Embedded JWT in every request |
| Rogue agents | N/A | Shadow agent fingerprinting + MITM detection |
| Data compliance | Manual review | Automatic PII/PHI scanning on all traffic |
| Approval gates | Email workflow | Real-time SSE-based HITL queue |
| Audit | Application logs | Cryptographically tamper-evident flight recorder |

---

## System Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        OPERATOR INTERFACE                            │
│                                                                      │
│         Next.js Dashboard :3000 (21 pages, 120+ components)         │
│         ┌─────────────────────────────────────────────────────┐     │
│         │  BFF proxy: HMAC-signed X-Agentum-Operator header   │     │
│         └──────────────────────┬──────────────────────────────┘     │
└────────────────────────────────│─────────────────────────────────────┘
                                 │ HTTP/REST
┌────────────────────────────────▼─────────────────────────────────────┐
│                         REST API :7071                                │
│                    58 endpoints · Swagger UI                          │
│            Agents · Policies · Sessions · Audit · Vault              │
│              MCP · Alerts · HITL · Compliance · Tenants              │
└──────────┬────────────────────────────────────────────────────────────┘
           │                           │                    │
           ▼                           ▼                    ▼
┌──────────────────┐  ┌───────────────────────┐  ┌─────────────────────┐
│  HTTPS Gateway   │  │    MCP Gateway :7072   │  │  Local PDP :7080    │
│      :7070       │  │    JSON-RPC guard      │  │  (optional sidecar) │
│  MITM proxy:     │  │    for AI tool calls   │  │  Cedar eval in      │
│  auth→authz→     │  │    Circuit breaker     │  │  ~50ns (cache hit)  │
│  classify→audit  │  │    per-tool scoping    │  │  Syncs from API     │
└─────────┬────────┘  └──────────┬────────────┘  └─────────────────────┘
          │                      │
          ▼                      ▼
┌─────────────────────────────────────────────────────────────────────┐
│                          BACKEND CRATES (16)                         │
│                                                                      │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐  ┌──────────┐  │
│  │  identity   │  │    authn     │  │   authz     │  │  audit   │  │
│  │ Ed25519     │  │ JWT verify   │  │ Cedar eval  │  │ Flight   │  │
│  │ Shadow det  │  │ Bloom filter │  │ HITL gate   │  │ recorder │  │
│  │ Agent reg   │  │ Delegation   │  │ PII scanner │  │ PG + CH  │  │
│  └─────────────┘  └──────────────┘  └─────────────┘  └──────────┘  │
│                                                                      │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐  ┌──────────┐  │
│  │  lifecycle  │  │    vault     │  │    mcp      │  │   sdk    │  │
│  │ State mach  │  │ Secret mgmt  │  │ JSON-RPC    │  │ Tower MW │  │
│  │ Kill switch │  │ Lease track  │  │ Server reg  │  │ Rust SDK │  │
│  │ Rotation    │  │ AWS/AZ/HCP   │  │ Circuit brk │  │ Proxy cfg│  │
│  └─────────────┘  └──────────────┘  └─────────────┘  └──────────┘  │
│                                                                      │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐  ┌──────────┐  │
│  │    cache    │  │    scylla    │  │  launcher   │  │lifecycle │  │
│  │ JWT cache   │  │ Hot-path     │  │ Shield      │  │ SIEM exp │  │
│  │ Route cache │  │ sessions     │  │ run/launch  │  │ Behavioral│  │
│  │ Redis L2    │  │ leases       │  │ TUI + cost  │  │ anomaly  │  │
│  └─────────────┘  └──────────────┘  └─────────────┘  └──────────┘  │
└─────────────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────▼───────────────────────────────────────┐
│                        DATABASE TIER                                  │
│                                                                      │
│  ┌────────────────┐  ┌─────────────┐  ┌────────┐  ┌─────────────┐  │
│  │  PostgreSQL    │  │ ClickHouse  │  │ Redis  │  │  ScyllaDB   │  │
│  │  (required)    │  │ (optional)  │  │ (opt.) │  │  (optional) │  │
│  │  195 migrations│  │ Audit events│  │ JWT    │  │  Sessions   │  │
│  │  Control plane │  │ 365d TTL    │  │ cache  │  │  Leases     │  │
│  │  Audit fallback│  │ LowCard. ↓  │  │ Revoke │  │  O(1) hot   │  │
│  └────────────────┘  └─────────────┘  └────────┘  └─────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## The Five Pillars

### 1. Identity

Every agent gets a unique **Ed25519 keypair** at registration:
- **Public key:** stored in PostgreSQL, used to verify JWT signatures
- **Private key:** AES-256-GCM encrypted at rest, only the agent holds the plaintext

**Shadow Detection:** The HTTPS gateway fingerprints all intercepted traffic looking for unknown agent signatures. Unregistered agents appear in the `/shadow` endpoint and can be promoted to the registry.

### 2. Authentication

Sessions use **JWT tokens** (HS256 by default, EdDSA for high-trust agents):
- Token contains: `sub` (agent_id), `jti` (unique ID for revocation), `iat`/`exp`, network context
- Every request to the gateway verifies the JWT signature
- Revoked JTIs are stored in an **XOR8 bloom filter** (loaded at startup from PostgreSQL) for sub-microsecond revocation checks
- **Delegation chains:** Agent A can delegate authority to Agent B; the chain is cryptographically verifiable

### 3. Authorization

**Cedar policy engine** evaluates `(principal, action, resource)` triples:
- Policies are stored per-agent as Cedar files in the `policies/cedar/` directory
- Evaluation is formally verifiable (terminating, decidable) — Cedar was proven correct in the OOPSLA 2023 paper
- **HITL gate:** High-risk actions can require human approval before proceeding
- **Capability tokens:** Scoped, time-limited tokens that bypass full policy evaluation for pre-approved actions

### 4. Lifecycle

Agents follow a state machine: `Provisioning → Active → Suspended → Quarantined → Decommissioned`

```
Provisioning ──→ Active
                  │
         ┌────────┼────────┐
         ▼        ▼        ▼
     Suspended Quarantine  Kill
         │        │      (→ Decomm.)
         └────────┘
         (re-activate)
```

- **Kill switch:** Terminates all sessions and blocks all traffic within **<3 seconds** (propagated via Redis pub/sub)
- **Credential rotation:** Automatic or manual rotation without agent downtime
- **Orphan detection:** Finds agents with no activity for configurable N days

### 5. Audit

**Append-only flight recorder** logs every authorization decision:
- Async queue — does not add latency to the request path
- **Dual sink:** PostgreSQL (required, always) + ClickHouse (optional, for high-volume analytics)
- ClickHouse uses MergeTree engine with 365-day automatic TTL purge and LowCardinality column compression
- Dead-letter queue for failed audit writes (visible in dashboard)

---

## The Three Runtime Services

### REST API (`:7071`)

The control plane. Manages agents, policies, sessions, vault, and compliance. Used by the dashboard and by operators via CLI/API. Protected by HMAC-SHA256 signed headers (`X-Agentum-Operator`).

**70+ endpoints across 25 route modules.** Interactive docs at `/swagger-ui`.

### HTTPS Gateway (`:7070`) + Local Agent (`:7073`)

A MITM TLS proxy that sits between AI agents and the external internet. Two modes:

**CONNECT Proxy (`:7070`)** — explicit proxy via `HTTPS_PROXY` env var:
```
Receive TLS   →  Parse HTTP  →  Verify JWT  →  Check blocklist
    →  Evaluate Cedar policy  →  Scan PII/PHI  →  LLM tool call filter
    →  Forward to upstream  OR  Return 403 Forbidden
```

**Transparent Proxy (`:7073`)** — kernel-level interception via eBPF/iptables:
```
eBPF connect4/6 or iptables REDIRECT → TLS MITM → detect LLM by path
    →  Parse tool calls from response → Two-gate policy evaluation
    →  Strip blocked tools → Stream SSE to client
```

Key optimizations: SIMD header parsing, per-tunnel memoization, connection pooling, buffer reuse, eBPF TC hook, H2 frame-by-frame streaming, in-memory Cedar PDP with policy sync.

### MCP Gateway (`:7072`)

A **JSON-RPC enforcement layer** for AI tool calls (Model Context Protocol). Enforces per-tool authorization scoping. Has a circuit breaker per registered MCP server. Manages MCP sessions and tool call history.

---

## Technology Stack

### Backend (Rust — 16 crates)

| Layer | Library | Purpose |
|---|---|---|
| Web framework | `axum` | REST API + MCP gateway |
| HTTP proxy | `hyper` | HTTPS MITM gateway |
| Async runtime | `tokio` | All async I/O |
| Database | `sqlx` | PostgreSQL (async, compile-time query checking) |
| Cedar | `cedar-policy` | Policy evaluation |
| TLS | `rustls` + `rcgen` | TLS interception + cert generation |
| Auth | `jsonwebtoken` + `ring` | JWT verify + Ed25519 |
| Cache | `papaya`, `arc-swap` | Lock-free in-process caching |
| Allocator | `mimalloc` | High-performance multi-threaded allocation |
| SIMD search | `memchr` | Blazing-fast header/body scanning |
| Metrics | `prometheus` | Prometheus metrics export |
| Tracing | `tracing` | Structured logging |
| TUI | `crossterm` + `ratatui` | Multi-agent live dashboard (launcher) |
| SIEM | custom | CEF / Splunk HEC / JSON export (lifecycle crate) |
| Password | `argon2` | API key hashing (PHC format) |

### Frontend (TypeScript)

| Layer | Library | Purpose |
|---|---|---|
| Framework | Next.js 16.2 | App Router, SSR, edge middleware |
| Language | TypeScript 5 strict | Type safety |
| State | TanStack React Query 5 | Server state, polling, invalidation |
| Forms | react-hook-form 7 + zod 4 | Forms + runtime validation |
| UI | shadcn/ui + Radix UI | Accessible component primitives |
| Styling | Tailwind CSS 4 | Utility-first CSS |
| Tables | TanStack React Table 8 | Sortable, filterable data tables |
| Charts | Recharts 2 | Security posture charts |
| Real-time | SSE (native browser) | HITL approvals, alert stream |

---

## Deployment Architecture

```
Internet
    │
    ▼
[Load Balancer / Nginx / Caddy]
    │
    ├──→ :3000  Next.js dashboard
    ├──→ :7071  REST API
    ├──→ :7070  HTTPS Gateway
    └──→ :7072  MCP Gateway

Databases (internal network only):
  PostgreSQL :5432
  Redis :6379
  ClickHouse :8123
  ScyllaDB :9042

Optional:
  Zitadel :8080 (OIDC)
  agentum-pdp :7080 (per-agent sidecar)
```

All databases should be on an internal network not accessible from the public internet. Use VPC, private subnets, or Docker's internal network.

---

## Multi-Region Considerations

Agentum is designed for single-region deployment. For multi-region:

- **PostgreSQL:** Use read replicas; write to primary, read from replicas for audit queries
- **Redis:** Use Redis Sentinel or Redis Cluster; revocation blocklist syncs from Redis
- **ClickHouse:** ClickHouse supports distributed tables for cross-region analytics
- **Policies:** Cedar policies are stored on disk; sync via shared NFS/S3 or re-distribute via GitOps
- **Gateway state:** Stateless per-request (memoization is per-process); no cross-region state needed

---

## Performance Characteristics

| Component | Metric | Value |
|---|---|---|
| PDP local cache hit (in-process) | Latency | p50 ~190 ns / p99 ~265 ns (laptop measurement; see [PDP_LATENCY_BASELINE.md](./PDP_LATENCY_BASELINE.md)) |
| PDP cold Cedar evaluation (in-process) | Latency | p50 ~17 µs / p99 ~25 µs for 1-rule policies; p50 ~73 µs / p99 ~124 µs for 50-rule realistic policies |
| PDP UDS round-trip (full HTTP path) | Latency | p50 ~105 µs / p99 ~333 µs (laptop loopback; varies by hardware) |
| Gateway HMAC header parse | Throughput | 27M ops/s (SIMD) |
| JWT verification | Latency | <0.1 ms |
| Cedar policy evaluation (full UDS PDP path) | Latency | <1 ms p99 target; measured laptop p99 ~333 µs — see [PDP_LATENCY_BASELINE.md](./PDP_LATENCY_BASELINE.md) |
| Kill switch propagation | End-to-end | <3 seconds |
| Audit write (async queue) | Impact on hot path | Zero |
| Gateway connection pool | Idle connections/host | 32 |
