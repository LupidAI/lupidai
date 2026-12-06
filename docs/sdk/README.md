# Agentum SDK — Developer Guide

Drop-in SDKs for embedding Agentum's policy + audit control plane into your
agent. Two clients, one model:

- **`AgentumClient`** — runtime. Your agent calls this on every tool/HTTP step
  to ask "am I allowed?" and to emit audit.
- **`AgentumAdminClient`** — control plane. Your platform/CI calls this to
  register agents, mint API keys, push policies. Used by humans and IaC, not
  by the agent itself.

> **API keys are tenant-scoped, not platform-scoped.** A tenant admin can mint
> keys for their own tenant. SuperAdmin (`admin@agentum.local`) is a *platform*
> role for managing tenants — not the default key issuer. See
> [Role boundaries](#role-boundaries).

---

## Install

| Language    | Install                                          | Source              |
|-------------|--------------------------------------------------|---------------------|
| TypeScript  | `npm install @lupid/agentum-sdk`                       | `sdk/typescript`    |
| Python      | `pip install agentum-sdk`                        | `sdk/python`        |
| Rust        | `cargo add agentum-sdk`                          | `crates/agentum-sdk`|
| Go          | `go get github.com/agentum/agentum-sdk-go`       | `sdk/go`            |
| Java/Kotlin | Maven coordinate `io.agentum:agentum-sdk`        | `sdk/java`, `sdk/kotlin` |

Other languages (PHP, Ruby, Swift, C++, Dart, .NET, PowerShell, Elixir) live
under `sdk/<lang>/` and follow the same shape.

---

## Quick start — runtime client

The runtime client is what your agent imports. Two values to wire:

```ts
import { AgentumClient } from "@lupid/agentum-sdk";

const client = new AgentumClient({
  baseUrl: process.env.AGENTUM_BASE_URL!, // http://localhost:7071 in dev
  apiKey:  process.env.AGENTUM_API_KEY!,  // minted in the dashboard, see below
});

const session = await client.connect({
  name: "my-bot",
  owner_email: "owner@example.com",
  purpose: "process customer support tickets",
  framework: "langchain",
});

if (!await session.isAllowed("http.post", "https://api.example.com")) {
  throw new Error("policy denied");
}
await session.close();
```

Python is identical in shape:

```python
from agentum_sdk import AgentumClient

client = AgentumClient(base_url=..., api_key=...)
session = client.connect(name="my-bot", owner_email=..., purpose=..., framework="langchain")
if not session.is_allowed("http.post", "https://api.example.com"):
    raise PermissionError("policy denied")
session.close()
```

### Framework wrappers

If you're using one of these, you don't write `isAllowed` checks yourself — the
wrapper handles it:

| Language   | Frameworks                                                              |
|------------|-------------------------------------------------------------------------|
| TypeScript | LangChain.js, Vercel AI SDK, OpenAI Assistants/Chat, Express, Next.js (App Router middleware + Server Actions), NestJS, Fastify |
| Python     | LangChain, CrewAI, AutoGen, FastAPI, Flask, Django                      |

Imports:

```ts
import { withAgentum } from "@lupid/agentum-sdk/frameworks/langchain";
import { agentumMiddleware } from "@lupid/agentum-sdk/frameworks/express";
```

```python
from agentum_sdk.frameworks.langchain import AgentumCallbackHandler
from agentum_sdk.frameworks.fastapi import agentum_middleware
```

---

## Quick start — admin client (control plane)

The admin client is for *operators* — humans, CI, Terraform — not the agent
runtime. Use it to register agents, mint API keys, push policies. It calls
the **tenant plane** of the API.

```ts
import { AgentumAdminClient } from "@lupid/agentum-sdk";

const admin = new AgentumAdminClient({
  baseUrl: process.env.AGENTUM_BASE_URL!,
  apiKey:  process.env.AGENTUM_TENANT_ADMIN_KEY!, // tenant-admin role
});

// Mint a runtime API key for an agent
const { id, plaintext } = await admin.apiKeys.mint({
  email: "my-bot@acme.com",
  role:  "operator",
  label: "my-bot-prod",   // idempotent: re-running with the same label is a no-op
});
// Save plaintext to your secret manager NOW. It is never returned again.

// One-shot bootstrap (idempotent — safe in CI):
await admin.bootstrap({
  agent:    { name: "my-bot", owner_email: "owner@acme.com", purpose: "..." },
  policies: [/* ... */],
  apiKeys:  [{ email: "my-bot@acme.com", role: "operator", label: "my-bot-prod" }],
});
```

### Role boundaries

| Role          | Can mint keys for           | Notes                                              |
|---------------|-----------------------------|----------------------------------------------------|
| Viewer        | —                           | read-only                                          |
| Operator      | —                           | day-2 ops, no provisioning                         |
| **Admin**     | own tenant only             | the right role for tenant-admin self-service       |
| **SuperAdmin**| any tenant                  | platform role; cross-tenant action is **audited** as `actor=platform` in the affected tenant's log |

Privilege-escalation guard: an Admin can never mint a key with role >= their
own. The plaintext returned by `mint()` is shown **exactly once**; only an
Argon2 hash is persisted.

### Where minting happens in the dashboard

- Tenant Admin (or SuperAdmin) → **API Keys** in the sidebar →
  *Mint key*. The dialog scopes the key to the caller's tenant automatically.
  Only SuperAdmins see a "Tenant ID" selector.

---

## Two integration patterns

Pick one or mix them. See [`overview.md`](./overview.md) for the full
trade-off table.

1. **Gateway proxy** — point your agent's HTTP client at
   `localhost:7070`. Zero code changes; all egress is intercepted, policy-
   checked, and audited. Requires the local CA in the agent's trust store.
2. **Explicit SDK calls** — call `session.isAllowed(...)` from your agent
   code. Better for non-HTTP work (DB drivers, in-process tools) and for
   sub-millisecond local-PDP decisions.

---

## API surface — admin client sub-APIs

Both TS (`AgentumAdminClient`) and Python (`AgentumAdminClient`) expose the
same sub-APIs:

- `agents`              — register / list / update / quarantine agents
- `policies`            — CRUD + validate + simulate Cedar policies
- `mcp`                 — MCP server registry + access grants
- `apiKeys`             — mint / list / rotate / revoke runtime keys
- `retention`           — audit retention + cold storage
- `tenantAuditKeys`     — rotate the per-tenant audit-chain signing key
- `tenantClassifications` — custom data-classification labels
- `dataSubjects`        — GDPR/CCPA export + erasure
- `policyBundle` (TS)   — GitOps bundle sync

For agent-scoped automation (a key that can only act on one agent), use
`AgentumAgentAdminClient` (TS) / `AgentumAgentAdminClient` (Py).

---

## Where to look next

- [`overview.md`](./overview.md) — gateway proxy vs SDK trade-offs
- [`onboarding-patterns.md`](./onboarding-patterns.md) — production patterns
  for multi-agent fleets, IaC, and SaaS deployments
- [`python.md`](./python.md) — Python-specific reference
- [`rust.md`](./rust.md) — Rust-specific reference

For the OpenAPI reference and route-by-route detail, see
[`docs/api/`](../api/). The deeper E2E design rationale lives in the.
