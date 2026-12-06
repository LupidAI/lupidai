# Agentum Documentation

**Agentum** is a purpose-built **Agentic Identity & Access Management (IAM) Control Plane** for AI agents. It provides cryptographic identity, Cedar-based authorization, PII/PHI data classification, human-in-the-loop approvals, SIEM integration, behavioral anomaly detection, and immutable audit logging for any AI agent framework.

---

## Documentation Index

### Getting Started
| Document | Description |
|---|---|
| [Installation](getting-started/installation.md) | Full installation guide — Docker Compose, bare metal, prerequisites |
| [Quick Start](getting-started/quick-start.md) | Run your first agent authorization in 5 minutes |
| [Configuration](getting-started/configuration.md) | All environment variables and configuration options |

### Architecture
| Document | Description |
|---|---|
| [Architecture Overview](architecture/overview.md) | System diagram, the five pillars, three runtime services |
| [Data Flow](architecture/data-flow.md) | Auth → authz → classification → audit request pipeline |
| [Database Schema](architecture/database-schema.md) | All 21 tables, 36 migrations, index strategy |
| [Multi-Tenancy](architecture/multi-tenancy.md) | Row-level isolation, tenant lifecycle, RBAC roles |

### API Reference
| Document | Description |
|---|---|
| [API Overview](api/overview.md) | Base URL, authentication headers, error format, pagination |
| [Agents](api/agents.md) | Register, list, update, kill, rotate, suspend, quarantine |
| [Policies](api/policies.md) | Cedar policy CRUD, simulate, reload |
| [Sessions, Tokens & Delegation](api/sessions.md) | JWT sessions, capability tokens, agent-to-agent delegation |
| [Audit Log](api/audit.md) | Query, filter, export audit events |
| [Vault](api/vault.md) | Credentials, ephemeral leases, revocation |
| [MCP](api/mcp.md) | MCP sessions, tool call history, server registry |
| [Alerts & HITL](api/alerts.md) | Alerts, human-in-the-loop approvals, SSE stream |
| [Compliance](api/compliance.md) | SOC 2, PCI-DSS, HIPAA report generation |
| [API Keys](api/api-keys.md) | Argon2-hashed API keys — create, list, revoke |
| [Devices](api/devices.md) | Device governance — register endpoints, per-device tool policies |

### Core Components
| Document | Description |
|---|---|
| [HTTPS Gateway](components/gateway.md) | MITM proxy — how it intercepts, authenticates, authorizes, and audits |
| [LLM Tool Call Filter](components/llm-filter.md) | Network-level LLM interception — tool call blocking, policy sync, bypass prevention |
| [Endpoint Shield](components/shield.md) | agentum-shield — Shield daemon, run/launch commands, TUI dashboard, cost budgets, vault injection |
| [Local PDP Sidecar](components/pdp.md) | Sub-millisecond local policy evaluation, cache, sync |
| [MCP Gateway](components/mcp-gateway.md) | JSON-RPC enforcement for AI tool calls |
| [Vault Backends](components/vault-backends.md) | Static, AWS Secrets Manager, Azure Key Vault, HashiCorp Vault |
| [SIEM Integration](components/siem.md) | CEF/Splunk/JSON export, dead-letter queue, behavioral anomaly detection |

### Frontend Dashboard
| Document | Description |
|---|---|
| [Frontend Overview](frontend/overview.md) | Next.js architecture, BFF pattern, auth flow, theming |
| [Dashboard Pages](frontend/pages.md) | All 21 pages — features, components, real-time behavior |

### SDK Integration
| Document | Description |
|---|---|
| [SDK Overview](sdk/overview.md) | Adoption path, supported languages, gateway vs. sidecar pattern |
| [Rust SDK](sdk/rust.md) | Tower middleware, session guard, proxy configuration |
| [Python SDK](sdk/python.md) | Lite mode (`agentum.init()`), LangChain, CrewAI, AutoGen integration |

### Deployment
| Document | Description |
|---|---|
| [Docker Compose](deployment/docker-compose.md) | Local and production Docker Compose deployment |
| [Production Deployment](deployment/production.md) | Kubernetes, bare metal, TLS, secrets management, hardening |
| [Endpoint Matrix](deployment/endpoint-matrix.md) | Per-OS enforcement tier matrix (Linux eBPF/iptables, macOS/Windows Shield) + deployment unit |
| [Environment Variables](deployment/environment-variables.md) | Complete reference for all env vars |
| [Vault & API Key Distribution](deployment/vault-api-key-distribution.md) | Secret distribution for launcher-managed agents |

### Security
| Document | Description |
|---|---|
| [Cryptography](security/cryptography.md) | Ed25519, AES-256-GCM, Argon2, HMAC-SHA256, JWT, XOR8 bloom filter |
| [Authorization](security/authorization.md) | Cedar policy engine, HITL approval gate, RBAC |
| [Audit Trail](security/audit.md) | Immutable flight recorder, ClickHouse sink, SIEM export, retention |
| [Anti-Tampering](security/anti-tampering.md) | Process hardening, bypass prevention, eBPF enforcement |

### Development
| Document | Description |
|---|---|
| [Dev Setup](development/setup.md) | Local development environment setup |
| [Testing](development/testing.md) | Unit tests, integration tests, E2E (Playwright), benchmarks |
| [Contributing](development/contributing.md) | Code conventions, migrations, PR process |


---

## Quick Overview

```
┌─────────────────────────────────────────────────────────────┐
│                     AGENTUM CONTROL PLANE                    │
├─────────────────┬────────────────────────┬──────────────────┤
│  REST API :7071 │  HTTPS Gateway :7070   │  MCP GW :7072    │
│  70+ endpoints  │  MITM proxy + enforce  │  JSON-RPC guard  │
├─────────────────┴────────────────────────┴──────────────────┤
│                     BACKEND CRATES (27)                      │
│  identity · authn · authz · audit · lifecycle               │
│  vault · cache · scylla · mcp · sdk · pdp                   │
│  llm-filter · ebpf-common · gateway · launcher · lifecycle  │
├──────────────────────────────────────────────────────────────┤
│              ENDPOINT (agentum-shield shield)               │
│  eBPF cgroup/connect4+6 · iptables REDIRECT · QUIC block    │
│  LLM tool call filter · in-memory Cedar PDP · policy sync   │
│  cost budgets · vault injection · TUI dashboard              │
├──────────────────────────────────────────────────────────────┤
│                   DATABASE TIER (4 layers)                    │
│  PostgreSQL (required) · ClickHouse · Redis · ScyllaDB       │
└──────────────────────────────────────────────────────────────┘
                              │
              ┌───────────────┴───────────────┐
              │   Next.js Dashboard :3000      │
              │   21 pages · 120+ components   │
              └───────────────────────────────┘
```

## The Five Pillars + LLM Interception + SIEM

1. **Identity** — Ed25519 keypair per agent, shadow agent detection
2. **Authentication** — JWT sessions, delegation chains, revocation bloom filter, API keys (Argon2)
3. **Authorization** — Cedar policy engine (<1ms), capability tokens, HITL gate, per-device tool policies
4. **Lifecycle** — State machine, kill switch (<3s), credential rotation, orphan detection, behavioral anomaly alerts
5. **Audit** — Append-only flight recorder, dual sink (PostgreSQL + ClickHouse), SIEM export (CEF/Splunk/JSON)
6. **LLM Interception** — Network-level tool call monitoring + blocking for all LLM providers

---

## Repository Structure

```
agentum/
├── crates/            # 16 Rust crates
│   ├── agentum-llm-filter/  # LLM response parsing + tool call filter
│   ├── agentum-gateway/     # HTTPS proxy + transparent proxy + policy sync
│   ├── agentum-shield/    # Endpoint binary: shield, run, launch, TUI
│   ├── agentum-lifecycle/   # SIEM integration + behavioral anomaly detection
│   ├── agentum-ebpf/        # eBPF kernel programs (connect4/connect6/TC)
│   ├── agentum-ebpf-common/ # Shared types between kernel + userspace
│   └── ...                  # 10 more crates
├── frontend/          # Next.js 16 dashboard (21 pages)
├── migrations/        # 36 SQLx migrations
├── policies/          # Cedar policy files
├── scripts/           # intercept.sh (one-command local agent)
├── certs/             # Local CA cert (auto-generated)
├── docs/              # This documentation
├── Dockerfile
├── docker-compose.yml
└── Makefile
```

---

## Key Numbers

| Metric | Value |
|---|---|
| API endpoints | 70+ |
| Backend crates | 27 |
| Dashboard pages | 21 |
| React components | ~120 |
| Database tables | 21 |
| SQL migrations | 36 |
| Unit + integration tests | 503+ |
| Frontend E2E tests | 181+ |
| API E2E tests | 92 |
| LLM filter unit tests | 66 |
| LLM filter E2E tests | 20 |
| eBPF programs | 3 (TC ingress, connect4, connect6) |
| SIEM backends | 3 (CEF, Splunk HEC, JSON) |

---

*Built with Rust (Axum, Hyper, SQLx, Cedar) + Next.js 16 + React 19 + TypeScript.*
