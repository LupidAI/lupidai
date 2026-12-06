# Agent Onboarding Patterns

How to wire an agent into Agentum. Three patterns cover the landscape; real
agents usually combine them.

> Related reading:
> [`docs/sdk/overview.md`](./overview.md) (two-stage adoption),
> [`docs/CEDAR_POLICY_GUIDE.md`](../CEDAR_POLICY_GUIDE.md) (writing policies).

---

## TL;DR — which pattern do I pick?

| You are gating… | Use | Why |
|---|---|---|
| Your own HTTP routes | **Pattern B** (`agentumGuard`) | You already trust your own code; gate in-process, near-zero overhead, no TLS trust to ship. |
| Third-party MCP servers (GitHub, Jira, Stripe…) | **Pattern A** (MCP gateway) | Agentum vaults the credential. Your code never sees the token. |
| Third-party HTTP APIs without an MCP surface | **Pattern C** (MITM proxy) | Transparent enforcement of raw HTTP — no code changes per call. Needs a trusted CA. |
| Inbound webhooks | **Pattern B**, via `agentumWebhookGuard` | Gate on the service-identity of the sender; no end-user in the loop. |
| Scheduled jobs / cron | **Pattern B**, service-identity session | No end-user session to bind — mint with `{ user: { service: "cron.nightly-billing" } }`. |

Full table is at the bottom of this page.

---

## Pattern A — Agentum-vaulted credentials + MCP gateway

The MCP gateway at `:7070` terminates MCP tool calls, injects the vaulted
credential at dispatch time, and writes an audit record per call. Your code
never sees the third-party token.

**Use for:** third-party MCP servers you consume (GitHub, Jira, Stripe,
Slack, internal MCP-wrapped services).

**Trust model:** Credential lives in Agentum's vault; the agent proves its
identity with an Agentum session JWT; Cedar authorizes the `tool_call`
resource (`server`, `tool`) before the gateway forwards the call.

**Audit completeness:** Full. Every tool call records `agent_id`,
`user_id`/`user_email` (when a session user is bound), `mcp_server_name`,
`tool_name`, request/response summary. `context.mcp_server_name` is
available inside Cedar policies (see §1.4.4 of the policy guide).

**Ergonomics:** Highest. No per-call code. Register the server once, grant
access once, done.

**Tradeoff:** Only works for services exposed as MCP. A raw HTTP API
without an MCP wrapper is Pattern C.

```ts
import { AgentumAdminClient } from "@lupid/agentum-sdk";

const admin = new AgentumAdminClient({
  baseUrl: "http://localhost:7071",       // REST API
  apiKey:  process.env.AGENTUM_ADMIN_KEY!,
});

// One-shot, idempotent — safe to re-run from Terraform / CI.
await admin.bootstrap({
  agent: {
    name:        "orders-agent",
    ownerEmail:  "platform@example.com",
    purpose:     "read orders and create shipping labels",
    framework:   "agentum-ts-sdk",
  },
  mcpServers: [
    {
      name: "shopify",
      url:  "https://mcp.shopify.internal",
      auth: { type: "bearer", token: process.env.SHOPIFY_TOKEN! },
    },
  ],
  grants: [
    { mcpServerName: "shopify", allowedTools: ["orders.list", "fulfillments.create"] },
  ],
});
```

At runtime, mint a session against Agentum, then point any MCP client at
the MCP gateway (`:7072`) using the session JWT. The gateway resolves the
`X-MCP-Server` header, injects the vaulted credential, and enforces Cedar:

```ts
import { AgentumClient } from "@lupid/agentum-sdk";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client";

const agentum = new AgentumClient({
  baseUrl: "http://localhost:7071",
  apiKey:  process.env.AGENTUM_OPERATOR_KEY!,
});
const session = await agentum.connectExisting("orders-agent", {
  user: { id: "u_42", email: "dana@example.com" },
});

// MCP traffic routes through the gateway at :7072.
// Agentum authorises the call and injects the vaulted token at dispatch time.
const mcp = new McpClient("http://localhost:7072", {
  headers: {
    Authorization: `Bearer ${session.jwt}`,
    "X-MCP-Server": "shopify",
  },
});
const orders = await mcp.callTool("orders.list", { limit: 10 });
```

You never touch `SHOPIFY_TOKEN` at runtime — it lives in Agentum's vault
and the gateway injects it when it forwards the call.

---

## Pattern B — BYO credentials + SDK `isAllowed()` pre-flight gate

Your service runs framework middleware that calls `session.isAllowed(action,
resource)` on every request — typically `@agentum/express`, `@agentum/nextjs`,
`@agentum/fastify`, `@agentum/nestjs`, or the equivalent Python / Go
packages. Cedar evaluates the request against the agent's policy; the
middleware returns `403`/`503` on deny, proceeds on allow.

**Use for:** gating routes on your own HTTP service (internal API, webapp,
webhook receiver, scheduled job).

**Trust model:** Honor system — your service opts in by calling the guard.
Nothing forces a caller to go through it. Fine for first-party code;
unsuitable for policing an untrusted binary (use Pattern C for that).

**Audit completeness:** Full — the middleware emits `request_allow` /
`request_denied` audits and populates the user / resource bindings from
the incoming request.

**Ergonomics:** Medium. Requires one middleware registration; policy
decisions are advisory for the rest of the handler.

**Tradeoff:** If you forget the guard on a new route, it's ungated. Add a
default-deny policy and let Cedar close that gap.

```ts
// src/server.ts
import express from "express";
import { AgentumClient } from "@lupid/agentum-sdk";
import {
  agentumMiddleware,
  agentumGuard,
} from "@lupid/agentum-sdk/frameworks/express";

const agentum = new AgentumClient({
  baseUrl: "http://localhost:7071",
  apiKey:  process.env.AGENTUM_OPERATOR_KEY!,
});

const app = express();

app.use(
  agentumMiddleware({
    runtime: agentum,
    agentId: process.env.AGENTUM_AGENT_ID!,
    userFromRequest: (req) => {
      const u = req.session?.user;
      return u ? { id: u.id, email: u.email } : null;
    },
  }),
);

app.get(
  "/orders/:id",
  agentumGuard({ action: "http.get", resource: "/orders/:id" }),
  async (req, res) => res.json(await loadOrder(req.params.id)),
);
```

> All middleware + guard helpers live under the framework subpath
> `@lupid/agentum-sdk/frameworks/express` (or `/fastify`, `/nestjs`, `/nextjs`).
> The main `@lupid/agentum-sdk` barrel exports `AgentumClient`,
> `AgentumAdminClient`, `PolicyBuilder`, and the typed error hierarchy —
> it does **not** export framework middleware (so apps that don't use
> Express don't pay for its code).

### Pattern B variants

| Variant | Helper | When to use |
|---|---|---|
| Signed-in user | `agentumMiddleware` + `agentumGuard` | The usual webapp route. |
| Inbound webhook | `agentumWebhookGuard` | Gate incoming traffic on a **service identity** (e.g., `"stripe"`), no end-user in the loop. Emits `webhook_receive` audit. |
| Scheduled task / cron | `client.connectExisting(agentId, { user: { service: "cron.nightly-billing" } })` + `session.isAllowed()` | No end-user to bind. Cedar sees `context.user.trust === "service"`. |
| Verified end-user (IdP JWT) | `agentumMiddleware({ tokenFromRequest })` | Forward the end-user's JWT so the Agentum backend re-verifies against the tenant IdP. |

> **Pitfall — bare `isAllowed` does not populate Cedar context.** The
> framework middleware (`agentumGuard`) reads `req.path`, `req.method`,
> body fields, and the session user, then passes them to Cedar as
> `context.path`, `context.method`, `context.request_data`, and
> `context.user`. The bare `session.isAllowed(action, resource)`
> shorthand sends only `action` + `resource` — `context.*` is empty.
> Policies authored via the DSL with `path_like`, `host`, or
> `whenContext` all gate on `context.*` and will default-deny under bare
> `isAllowed`. Two correct shapes:
>
> ```ts
> // Option 1 — middleware (recommended). Context is built for you.
> app.get("/orders/:id",
>   agentumGuard({ action: "http.get", resource: "/orders/:id" }),
>   handler);
>
> // Option 2 — bare call with explicit context.
> const ok = await session.simulate("http.get", req.path,
>   { context: { path: req.path } });
> ```
>
> The cron / webhook variants in the table above gate on actions like
> `job.run` or `webhook.receive` whose policies *don't* use
> `context.path`, so the bare `isAllowed("job.run", "<job-name>")` form
> works without extra context.

---

## Pattern C — BYO credentials + MITM gateway

Configure the agent's HTTP client to use the gateway at `:7070` as its
proxy. The gateway terminates TLS, evaluates the request against the
agent's Cedar policy, and either forwards or blocks. Works for any raw
HTTP API — no MCP wrapper needed, no code change per call.

**Use for:** third-party HTTP APIs without an MCP surface; retrofitting
enforcement onto an existing agent without touching its code paths;
agents in languages or runtimes where a native SDK isn't viable.

**Trust model:** The agent process trusts the gateway's CA; the gateway
sees plaintext bodies for policy evaluation and audit. Credentials live
with the agent (BYO), but every call passes through a Cedar-gated choke
point.

**Audit completeness:** Full, including request/response summaries. PII /
PHI redaction runs in the gateway.

**Ergonomics:** Highest for retrofit — often a one-line env-var change.
Requires installing Agentum's CA into the agent's trust store, which is
non-trivial in some environments (Lambda, Fargate, K8s pods).

**Tradeoff:** CA install + TLS interception. Extra ~1 ms per call.
Body-scanning means the gateway sees request payloads in cleartext.

```python
# Python — one-call wiring via the SDK helper (Sprint 2.3.1)
from agentum_sdk import AgentumClient

client = AgentumClient("http://localhost:7071", api_key="sk-…")
client.configure_mitm_proxy(name="checkout-bot", purpose="invoice lookups")

# All `requests` / `httpx` / OpenAI / Anthropic calls now pass through
# Agentum — every one logged, evaluated against Cedar, allowed or denied.
```

```ts
// Node — identical one-call surface in the TypeScript SDK
import { AgentumClient } from "@lupid/agentum-sdk";

const client = new AgentumClient({ baseUrl: "http://localhost:7071", apiKey: "sk-…" });
await client.configureMitmProxy({ name: "checkout-bot", purpose: "invoice lookups" });
```

```go
// Go — identical one-call surface in the Go SDK
import (
    "context"
    "github.com/agentum/agentum-go/agentum"
)

c := agentum.NewClient("http://localhost:7071", agentum.WithAPIKey("sk-…"))
cfg, err := c.ConfigureMitmProxy(context.Background(), &agentum.MitmProxyOptions{
    Name:    "checkout-bot",
    Purpose: "invoice lookups",
})
_ = cfg // carries ProxyURL, CaPath, and the short-lived ProxyToken
```

Under the hood, each helper (a) enrolls with the gateway using the
client's API key, (b) downloads the gateway CA PEM, (c) writes it to
`~/.agentum/ca.pem` by default, and (d) sets `HTTPS_PROXY` /
`HTTP_PROXY` / `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` /
`REQUESTS_CA_BUNDLE` so every library that respects standard proxy /
CA env vars — OpenAI, Anthropic, `requests`, `httpx`, `undici`,
`net/http` — transparently routes through the gateway with the
Agentum CA trusted.

The returned `ProxyToken` is short-lived (1 h by default). Long-running
processes should call the helper again before expiry, or (when they
already have a live session) cache the returned `CaPath` and manage
their own proxy credentials.

### When to use MITM (Pattern C) vs the SDK guard (Pattern B)

| Situation | Pattern to reach for |
|---|---|
| Retrofitting governance onto an existing agent without touching call sites | **C — MITM** (env-var only) |
| Third-party HTTP APIs with no MCP surface (Stripe, Twilio, custom REST) | **C — MITM** |
| Agents in runtimes where no native SDK exists (shell scripts, sidecars) | **C — MITM** |
| Calling into **your own** HTTP routes (internal APIs, webhooks) | **B — SDK guard** |
| You need the gateway to redact PII/PHI out of the wire before egress | **C — MITM** |
| The agent runs in Lambda / Fargate / Cloud Run where CA install is painful | **B — SDK guard** or **A — MCP gateway** |
| The agent already uses MCP servers; credentials should live in the vault | **A — MCP gateway** |

MITM and SDK guard can coexist in the same process. Gate inbound webhooks +
internal-API consumers with Pattern B, and point outbound third-party
HTTP traffic through Pattern C — both contribute to the same Cedar
policy and the same audit trail.

---

## Side-by-side

|   | **A** — MCP gateway + vaulted creds | **B** — SDK guard (BYO creds) | **C** — MITM proxy (BYO creds) |
|---|---|---|---|
| **Choke point** | MCP gateway at `:7070` | Your own process (framework middleware) | HTTPS proxy at `:7070` |
| **Credential handling** | Agentum vault | Your service (env / secret manager) | Your service (env / secret manager) |
| **Code changes per call site** | None | One `agentumGuard` per route | None (env-var only) |
| **TLS interception / CA install** | Not needed | Not needed | **Required** |
| **Enforcement of rogue code** | Yes — can't call MCP without a session | No — honor system | Yes — process can't bypass its own proxy config without explicit work |
| **Audit scope** | Every MCP tool call | Every guarded route | Every outbound HTTP call |
| **Best for** | Third-party MCP servers | Your own HTTP routes + webhooks + cron | Third-party HTTP APIs / retrofit |
| **Latency overhead** | One network hop (MCP gateway) | ~sub-ms (in-process Cedar via cache) | ~1 ms (gateway eval) |

---

## Composite patterns

Real agents almost always use **more than one** pattern at a time. Gate
each surface with the tool that fits it; let Cedar hold the common policy
across all four.

### Worked example — CodeForge, a code-review agent

CodeForge:

1. Exposes an **HTTP API** (`/reviews`, `/suggestions/:id`) that its
   webapp calls — gated by **Pattern B**.
2. Calls **GitHub** and **Jira** as MCPs — **Pattern A** (Agentum holds
   both tokens; CodeForge never sees them).
3. Receives **webhooks** from GitHub when a PR opens — **Pattern B**
   with `agentumWebhookGuard` (service identity = `"github-webhook"`).
4. Runs a **nightly cleanup cron** that archives closed reviews —
   **Pattern B** with a service-identity session.

Single agent record. Single Cedar policy. Four integration surfaces.

#### Topology

```
                ┌──────────────────────────────────────────────┐
                │              CodeForge (one agent)           │
                │                                              │
  end users ───►│  Express routes ── agentumGuard() ──► Cedar  │  Pattern B
                │                                              │
  GitHub ──────►│  /webhooks/gh ── agentumWebhookGuard() ──►   │  Pattern B (service)
                │                                              │
  cron ────────►│  nightlyArchive() ── session.isAllowed() ──► │  Pattern B (service)
                │                                              │
                │  outbound GitHub call ──► MCP gateway ──►    │  Pattern A
                │  outbound Jira   call ──► MCP gateway ──►    │  Pattern A
                └──────────────────────────────────────────────┘
                                   │
                              audit events
                                   ▼
                               Agentum API
```

#### Provisioning once (idempotent)

```ts
import { AgentumAdminClient } from "@lupid/agentum-sdk";

const admin = new AgentumAdminClient({
  baseUrl: "http://localhost:7071",
  apiKey:  process.env.AGENTUM_ADMIN_KEY!,
});

await admin.bootstrap({
  agent: {
    name:        "codeforge",
    ownerEmail:  "platform@example.com",
    purpose:     "review pull requests and triage them into Jira",
    framework:   "agentum-ts-sdk",
  },
  mcpServers: [
    { name: "github", url: "https://mcp.github.internal",
      auth: { type: "bearer", token: process.env.GITHUB_TOKEN! } },
    { name: "jira",   url: "https://mcp.jira.internal",
      auth: { type: "bearer", token: process.env.JIRA_TOKEN! } },
  ],
  grants: [
    { mcpServerName: "github", allowedTools: ["pulls.get", "reviews.create"] },
    { mcpServerName: "jira",   allowedTools: ["issues.create", "issues.update"] },
  ],
  apiKeys: [
    { role: "operator", label: "codeforge-runtime", agentScope: "__SELF__" },
  ],
});
```

The one `apiKeys[0].plaintextKey` returned from this call is the operator
key CodeForge's runtime uses — scope-locked to this agent so a compromise
can't fan out. Distribute it via your secrets manager (see the key
distribution guidance later in this document).

#### Runtime wiring — all four surfaces in one codebase

```ts
// src/server.ts
import express from "express";
import cron from "node-cron";
import { AgentumClient } from "@lupid/agentum-sdk";
import {
  agentumMiddleware,
  agentumGuard,
  agentumWebhookGuard,
} from "@lupid/agentum-sdk/frameworks/express";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client";

const agentum = new AgentumClient({
  baseUrl: "http://localhost:7071",
  apiKey:  process.env.AGENTUM_OPERATOR_KEY!,    // from bootstrap
});
const agentId = "codeforge";

const app = express();

// ── 1. HTTP API: Pattern B ──────────────────────────────────────────────
app.use(
  agentumMiddleware({
    runtime:         agentum,
    agentId,
    userFromRequest: (req) => req.session?.user ?? null,
  }),
);
app.get("/reviews",
  agentumGuard({ action: "http.get", resource: "/reviews" }),
  listReviews);
app.post("/reviews",
  agentumGuard({ action: "http.post", resource: "/reviews" }),
  createReview);

// ── 2. GitHub webhook: Pattern B (service identity) ─────────────────────
app.post(
  "/webhooks/github",
  agentumWebhookGuard({
    runtime:         agentum,
    agentId,
    source:          "github.push",
    serviceIdentity: "github-webhook",
    action:          "webhook.receive",
  }),
  async (req, res) => {
    const session = req.agentum!.session;      // already minted + gated
    await handlePush(session, req.body);
    res.sendStatus(204);
  },
);

// ── 3. Outbound GitHub + Jira calls: Pattern A ──────────────────────────
function mcpFor(session, server) {
  return new McpClient("http://localhost:7072", {
    headers: {
      Authorization: `Bearer ${session.jwt}`,
      "X-MCP-Server": server,
    },
  });
}

async function createReview(req, res) {
  const session = req.agentum!.session;
  const pr = await mcpFor(session, "github").callTool("pulls.get",
    { owner: req.body.owner, repo: req.body.repo, number: req.body.num });
  await mcpFor(session, "jira").callTool("issues.create",
    { project: "CF", summary: `Review: ${pr.title}` });
  res.sendStatus(201);
}

// ── 4. Nightly cron: Pattern B (service identity) ───────────────────────
cron.schedule("0 2 * * *", async () => {
  const svc = await agentum.connectExisting(agentId, {
    user: { service: "cron.codeforge-archive" },
  });
  if (!(await svc.isAllowed("job.run", "codeforge-archive"))) return;
  await archiveClosedReviews(svc);
  await svc.close();
});

app.listen(8080);
```

#### One Cedar policy governs all four surfaces

```cedar
// PR reviewers can read reviews; only team leads can create them.
permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"/reviews"
) when { context.user.trust == "trusted" };

permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"/reviews"
) when {
  context.user.trust == "trusted" &&
  context.user.attributes has "role" &&
  context.user.attributes.role == "lead"
};

// GitHub webhooks from the github-webhook service identity only.
permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"webhook.receive",
  resource  == Agentum::Resource::"github.push"
) when {
  context.user.trust == "service" &&
  context.user.id    == "github-webhook"
};

// Nightly cron: service identity, one specific job.
permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"job.run",
  resource  == Agentum::Resource::"codeforge-archive"
) when {
  context.user.trust == "service" &&
  context.user.id    == "cron.codeforge-archive"
};

// MCP tool calls: GitHub read + PR review; Jira ticket create.
permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"mcp.tool_call",
  resource  == Agentum::Resource::"pulls.get"
) when { context.mcp_server_name == "github" };

permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"mcp.tool_call",
  resource  == Agentum::Resource::"reviews.create"
) when { context.mcp_server_name == "github" };

permit (
  principal == Agentum::Agent::"codeforge",
  action    == Agentum::Action::"mcp.tool_call",
  resource  == Agentum::Resource::"issues.create"
) when { context.mcp_server_name == "jira" };
```

Prefer the builder? The same policy expressed via `PolicyBuilder`:

```ts
import { PolicyBuilder } from "@lupid/agentum-sdk";

const spec = new PolicyBuilder()
  .permitHttp({ method: "GET",  host: "*", path: "/reviews",
                whenUser: { trust: "trusted" } })
  .permitHttp({ method: "POST", host: "*", path: "/reviews",
                whenUser: { trust: "trusted", attributeEquals: { role: "lead" } } })
  .permitAny({ resource: "github.push",
               whenUser: { trust: "service", attributeEquals: { id: "github-webhook" } } })
  .permitAny({ resource: "codeforge-archive",
               whenUser: { trust: "service", attributeEquals: { id: "cron.codeforge-archive" } } })
  .permitMcp({ server: "github", tool: "pulls.get" })
  .permitMcp({ server: "github", tool: "reviews.create" })
  .permitMcp({ server: "jira",   tool: "issues.create" })
  .build();

await admin.policies.applyDeclarative("codeforge", spec);
```

---

## Audit coverage at a glance

Every pattern emits audit events tagged with the agent + (when present)
the end-user / service identity. A complete trail for CodeForge looks
like:

| Surface | Audit event | `user_trust` | `user_id` |
|---|---|---|---|
| HTTP allow | `request_allow` | `trusted` / `verified` | end-user email |
| HTTP deny | `request_denied` | `trusted` / `verified` | end-user email |
| Webhook receive | `webhook_receive` | `service` | `github-webhook` |
| Nightly cron | `session.user.service_assertion` | `service` | `cron.codeforge-archive` |
| MCP allow | `mcp.tool_call` | inherited from session | inherited from session |
| MCP deny | `mcp.tool_denied` | inherited from session | inherited from session |

Query by `agent_id` to get CodeForge's complete activity across all four
surfaces from one query.

---

## Anti-patterns

- **Registering your own API as an MCP server.** If the API is yours,
  gate it with Pattern B in-process. Wrapping it as MCP to then call it
  through the gateway is a circular trip that buys nothing.
- **Using Pattern C to gate your own HTTP routes.** Forces TLS
  interception on your own box for a policy decision you can make
  in-process. Pattern B is cheaper and has no CA install.
- **Registering one agent per end-user.** Agents are the *actors* —
  CodeForge is one agent. End-users are bound to sessions via
  `connect({ user: { id, email } })`; they are not agents. See the
  agent-vs-user disambiguation later in this document.
- **`admin.bootstrap()` at runtime start-up.** Bootstrap is a provisioning
  call (Admin key). Replicated services that call it on every boot will
  serialize on the agent-name unique constraint and leak audit noise.
  Provision once (Terraform / CI / dashboard); run with
  `connectExisting()` + an operator-scoped key.

---

## Internal vs external — which APIs go where?

The single most common onboarding mistake is registering an API as an MCP
server *because Agentum can*, when the API is yours. Pattern A and Pattern C
are for APIs you **don't own the code of**. Pattern B is for APIs you do.
Ownership — not protocol, not network boundary — is the test.

### Decision tree

```
Does your team own the source code of the API being called?
│
├── YES — it's an INTERNAL API.
│   │
│   └── Use Pattern B (`agentumGuard()` middleware in the API itself).
│       Do NOT register it as an MCP server.
│       Do NOT proxy it through the MITM gateway.
│       Your service already has its own credentials and trusts itself.
│
└── NO — it's an EXTERNAL API (third-party, vendor, or another team's
    service that you only consume).
    │
    ├── Does it expose an MCP surface (or can be wrapped as one)?
    │   │
    │   ├── YES → Use Pattern A (MCP gateway + vaulted credential).
    │   │        Agentum stores the token; your code never sees it.
    │   │
    │   └── NO  → Use Pattern C (MITM proxy). Outbound HTTP is
    │            transparently gated; credentials still live in your
    │            service (or BYO from a secrets manager).
```

### Internal APIs — Pattern B, no credential injection

An **internal API** is one whose source you can edit. Examples: your
team's webapp backend, the order-service your team ships, the internal
admin console you wrote yourself.

- **Use:** `agentumGuard()` middleware (Express, Fastify, NestJS, Next.js,
  FastAPI, Django, Flask, Gin, Chi, Echo) directly inside the service.
- **Authentication:** the service already authenticates its callers
  (cookies, session JWTs, OIDC, mTLS — whatever you already do). Agentum
  is layered on top to authorize the call against Cedar policy and to
  emit the audit record.
- **Credentials:** none injected. The service is talking to itself or to
  its own database; it already holds whatever credentials it needs. The
  point of Agentum here is **policy + audit**, not credential brokerage.
- **Anti-pattern (see [Anti-patterns](#anti-patterns)):** registering
  your own API as an MCP server. That sends every call out through the
  MCP gateway, back into your own process — a network round-trip and a
  TLS terminator added for nothing. Pattern B is in-process and free.

### External APIs — Pattern A or C, Agentum holds the credential

An **external API** is one whose source you cannot edit. You consume it
as a black box. Examples: GitHub, Stripe, Shopify, Slack, the OpenAI
API, another team's internal service that you only call.

- **Has an MCP surface?** Use **Pattern A**. Register the MCP server
  once, vault the third-party token, and let the gateway dispatch tool
  calls. The credential never reaches your process.
- **No MCP surface?** Use **Pattern C** (MITM proxy). Set
  `HTTPS_PROXY` and trust the Agentum CA; outbound HTTPS is decrypted,
  policy-evaluated, and re-encrypted by the gateway. Credentials live
  wherever you already keep them; Agentum just gates the egress and
  audits each request.
- **Why injection here, not for internal:** for an external API, the
  credential is sensitive and shared across many callers; centralising
  it in Agentum's vault means rotation is one operation and exfiltration
  surface is one process, not N. For an internal API, the credential is
  the service's own — there is nothing for Agentum to broker.

### Edge case: internal-but-consumed-cross-team

Team A's billing service is internal *to team A*. Team B's agent calls
it. Which pattern?

- **Default: still Pattern B**, applied at team A's billing service.
  Team A owns the code; gating it in-process is the cheapest, most
  honest place. Team B's agent calls it as a normal authenticated HTTP
  client; team A's `agentumGuard()` enforces who-can-do-what.
- **Switch to Pattern A only if** team A wants to govern team B's
  *consumption pattern* without trusting team B's process — then team A
  exposes an MCP wrapper, vaults the inter-team credential in Agentum,
  and team B calls it as a Pattern A consumer. This is rare and adds a
  hop; only do it when the consumer cannot be trusted to gate itself.

The shorthand: **gate at the side that owns the code.** If both sides
own code, gate at the producer (Pattern B in the producer). If only the
consumer owns code, you're back to Pattern A or C.

---

## Distributing API keys from ops to devs

A newly minted `ak_…` key is a bearer credential — whoever holds the
plaintext holds the authority the key was minted with. It is printed
**once**, on the admin/ops workstation that ran `scripts/mint-admin-key.sh`
(on-prem) or received the SaaS onboarding email. Nothing on the Agentum
side can retrieve it again; the server stores only an Argon2 hash. So the
handoff from the person who mints the key to the person who runs the
code is the only window where the plaintext is in flight — and it's
where keys leak in practice.

### Recommended — shared secret manager

Put the key in whatever your team already trusts for shared credentials.
Any of these is fine, in decreasing order of how structurally they
prevent "I pasted it into the wrong window":

1. **1Password / Bitwarden / Dashlane shared vault.** Dev-team
   item with ACL. Devs read via CLI (`op read`) or SDK plugin so the
   plaintext never hits the clipboard unless they copy it
   themselves. Rotation: re-populate the same item; everyone's next
   fetch picks it up.
2. **HashiCorp Vault / AWS Secrets Manager / GCP Secret Manager /
   Azure Key Vault.** Put the key at a stable path
   (e.g. `secret/agentum/<tenant>/runtime-operator-key`). Services
   read it at startup. Rotation: write the new value under the same
   path; services re-read on next restart or via the platform's
   rotation hook. This is also what CI should use — see below.
3. **Platform-native per-app secrets.** Fly.io `fly secrets`,
   Vercel / Netlify env, AWS ECS task-definition `secrets[]` → Secrets
   Manager, Kubernetes `Secret` objects. Same properties as above but
   scoped to one service.

### Acceptable — dashboard copy-to-clipboard into a vault

The `/api-keys` page copies the plaintext to the clipboard once, at
creation time. Paste it **directly into your vault** and close the
window. The dashboard itself is HTTPS-only; the at-risk moment is the
few seconds the value sits on the system clipboard.

> A `.env`-file download from the dashboard is on the roadmap but not
> yet implemented — for now, copy-paste into a vault is the closest
> thing.

### NOT recommended

- **Slack / email / Jira / Linear / Notion**, even in a "secure"
  channel or a "just-for-dev" DM. These are forever-searchable across
  the entire workspace, get backed up to archives outside of your
  team's control, and are a frequent incident cause. If this is what
  you have today, stop and set up the vault path above first.
- **Committed to git**, even in a private repo, even in a `.env.example`
  with a note to replace it. GitHub's secret scanner and every
  forked-clone makes this a scan-to-revocation exercise within hours.
- **Pinned in a terminal history / `~/.bash_history`.** Export via
  `HISTIGNORE` or source from a vault CLI at runtime
  (`export AGENTUM_RUNTIME_KEY=$(op read op://agentum/runtime-key)`)
  so the plaintext never lands in history.

If you discover a key took any of these paths, **revoke it and rotate
immediately** — `POST /admin/api-keys/:id/rotate` with
`grace_seconds: 0` cuts over atomically; the old value stops
authenticating on the next request.

### CI and service keys — scope-lock them

A key that a CI pipeline uses, or a long-running service holds in
memory, should never be the same key a human admin uses to mint other
keys. Cut a dedicated key and lock it down with every tightening lever
Sprint 1.2 gave you. The CLI form:

```bash
agentum admin api-keys mint \
  --email ci-bot@example.com \
  --role operator \
  --agent orders-agent \           # scope to one agent only
  --expires-in 90d \               # time-box the blast radius
  --ip-allow 10.0.0.0/16 \         # lock to runner IP range
  --ip-allow 192.0.2.128/25 \
  --scope-features read_only       # opt into feature flags
```

Each flag narrows what the key can do if it leaks:

| Flag | Effect on a leaked key |
|---|---|
| `--agent <name>` | Calls targeting any other agent are rejected (`AgentumScopeMismatchError` / `403`). Scoped keys also can't mint more keys or register agents — see `middleware/auth.rs` `reject_scoped_key`. |
| `--expires-in 90d` | Authenticates for 90 days, then returns `KeyExpired`. Re-issue on rotation, don't extend. |
| `--ip-allow <cidr>` | Calls from outside the CIDR list are rejected before the route runs. Repeat the flag for multiple ranges. Enforced against `X-Forwarded-For` / `X-Real-IP`; set those correctly at your edge. |
| `--scope-features <name>` | Opts into explicit feature flags. Intended for progressive rollout of additional capabilities — leave unset unless your platform team has defined the flag. |

Equivalent SDK call:

```ts
await admin.apiKeys.mint({
  email:         "ci-bot@example.com",
  role:          "operator",
  agentScope:    "orders-agent",
  expiresIn:     "90d",
  ipAllowCidrs:  ["10.0.0.0/16", "192.0.2.128/25"],
  scopeFeatures: ["read_only"],
});
```

**Rotation in CI** — `POST /admin/api-keys/:id/rotate` mints a
replacement, inherits the same scope/role/tenant/CIDR list, and sets a
grace window (default 24 h) during which both keys authenticate. Pattern:
write the new plaintext to the vault; CI picks it up on next run; the old
key stops authenticating when the grace window expires. No CI downtime,
no coordinated restart.

### Roles at handoff time

Match the key role to the smallest surface the consumer actually needs.
Ops minting a key should default to `operator` and only upgrade to
`admin` if the consumer demonstrably needs to mint keys, register agents,
or modify policies. The full taxonomy is in
[`docs/api/api-keys.md`](../api/api-keys.md).

- **`operator`** — runtime traffic. Opens sessions, evaluates policy,
  reads audit. Cannot mint keys, register agents, write policies. **This
  is what a deployed app should hold.**
- **`admin`** — ops plane. Registers agents, writes policies, mints
  operator keys within its tenant. Hold on admin/ops workstations and in
  IaC pipelines that run `admin.bootstrap()`.
- **`superadmin`** — platform plane. Cross-tenant, for Agentum operators
  only. A tenant's own staff should never need one.

An admin key in a webapp's env is an anti-pattern — a compromised webapp
could then register agents and rewrite policies tenant-wide. Sprint 1.6.11
expands on this under "Production deployment patterns".

---

## Agent vs end-user vs resource — don't mix these up

The single most common conceptual mistake during onboarding is collapsing
three different things into the word "user":

- the **agent** (the AI bot or service doing the acting),
- the **end-user** (the human the agent is acting on behalf of), and
- the **resource** (the thing being acted upon).

Get this wrong and you end up registering 1000 patients as 1000 agents,
or trying to gate "doctor Alice can see patient #42" with a Cedar rule
that names Alice as the agent. Both wreck the audit trail and neither
makes policy tractable.

### The three roles, side by side

|   | **Agent** | **End-user** | **Resource** |
|---|---|---|---|
| **Definition** | The actor — the AI bot, service, or background job doing the work. | The human on whose behalf the agent is acting. | The thing the agent is acting *on*. |
| **MedRelay example** | `MedBot` — one agent record, shared across the hospital. | Dr. Alice, Nurse Bob — ~50 humans who log in. | Patient #42's chart, prescription #917 — thousands of records. |
| **CodeForge example** | `codeforge` — one agent record. | Reviewer Dana (`dana@example.com`). | Pull request #1234, issue `CF-88`. |
| **Lifecycle** | Registered once (via `admin.bootstrap()`, CLI, or dashboard). | Represented only for the lifetime of a session. | Never represented in Agentum as a first-class row — referenced by ID in audit + Cedar context. |
| **Count** | 1 per bot/service (or per framework instance for fleets). | N per tenant, N per session window. | Unbounded, per-request. |
| **Identity in Agentum** | `agent_id` (UUID) + `agent.name` unique per tenant. | `user.id` + `user.email` (or `user.service` for non-human actors) on the session. | `resource_id` audit column; `context.request_data` + path/query fields in Cedar. |
| **Where it's bound** | `AgentumClient.connect…()` / `admin.bootstrap()`. | `connect…({ user: { id, email, attributes } })` or `{ user: { service, source } }`. | Derived by middleware from the request path / body; audit `resource_id` written by the guard. |

### Decision tree

Answer two questions and the answer is unambiguous:

```
┌─ 1. Is this thing DOING the acting, or being ACTED UPON?
│
├── DOING (it calls an API, runs code, sends requests)
│   │
│   └─ 2. Is it autonomous software (a bot, worker, scheduled job,
│         webhook sender) — or is it a logged-in human?
│      │
│      ├── SOFTWARE  → **Agent.** Register once. Use `admin.bootstrap()`
│      │              (once per deploy, not per request).
│      │              For service-to-service actors without a human in
│      │              the loop (webhooks, crons, other bots), add a
│      │              service-identity session:
│      │                `connect…({ user: { service: "cron.nightly" } })`
│      │
│      └── HUMAN     → **End-user.** Bound per session, not per agent.
│                      `connect…({ user: { id, email, attributes } })`.
│                      Do not register end-users as agents.
│
└── ACTED UPON (it's a row in a database, a file, a patient, a PR,
                an order, a claim — the agent is reading or writing it)
    │
    └── **Resource.** Never registered in Agentum. Referenced by ID:
        • `resource_id` column on audit events (Sprint 1.1)
        • `context.request_data` + path fields in Cedar (Sprint 1.4)
        • URL path segments / request-body fields your own service
          already reads and passes to `agentumGuard`.
```

### Worked example — MedRelay

MedRelay is a clinical assistant: `MedBot` reads and updates patient
charts, acting on behalf of the hospital's doctors and nurses.

```
Patients:  #42, #43, #44, … (thousands)  ←── RESOURCES — referenced by
                                              patient_id; never registered
                                              as agents or users.

Staff:     Dr. Alice, Nurse Bob, …       ←── END-USERS — logged in per
           (tens to a few hundred)           session; `user.id` +
                                              `user.email` + `attributes`
                                              (e.g. `role: "physician"`).

Software:  MedBot                        ←── ONE AGENT. One record.
                                              Registered during deploy.
```

The Cedar rule that gates "a physician may read any patient's chart":

```cedar
permit (
  principal == Agentum::Agent::"medbot",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"/patients/*"      // path glob
) when {
  context.user.trust == "trusted" &&
  context.user.attributes has "role" &&
  context.user.attributes.role == "physician"
};
```

Notice what isn't there:

- No `principal == Agentum::Agent::"alice"` — Alice is not an agent.
- No `resource == Agentum::Resource::"patient-42"` hardcoded per
  patient — the `*` glob matches each chart; `resource_id` in the
  audit record pins which one actually got accessed.

At runtime the wiring is:

```ts
// At deploy time — ONCE. Not per request.
await admin.bootstrap({
  agent: { name: "medbot", ownerEmail: "platform@hospital.io",
           purpose: "read and update patient charts", framework: "medrelay" },
});

// At request time — per logged-in clinician.
const session = await agentum.connectExisting("medbot", {
  user: {
    id:         "alice@hospital.io",
    email:      "alice@hospital.io",
    attributes: { role: "physician", department: "cardiology" },
  },
});

// The guard reads `req.params.id` and emits it as `resource_id`.
app.get("/patients/:id",
  agentumGuard({ action: "http.get", resource: "/patients/:id" }),
  async (req, res) => res.json(await loadChart(req.params.id)),
);
```

The resulting audit row has `agent_id = medbot`, `user_email =
alice@hospital.io`, `resource_id = 42`. Querying "who touched patient
#42?" is one indexed lookup.

### Anti-patterns (see also the [Anti-patterns](#anti-patterns) section)

- **"Register each patient as an agent."** Agents are actors; patients
  are acted upon. Registering N patients gives you N agent-name unique
  constraints to fight, N Cedar policies to author, and an audit trail
  where `agent_id` encodes the patient instead of the bot. Use one
  agent; reference patients via `resource_id`.
- **"Register each doctor as an agent."** Doctors are humans; they log
  in, they don't run code. Bind them per-session with
  `connect…({ user })`. Registering them as agents means you ship an
  agent-level API key to every doctor (see
  [Distributing API keys](#distributing-api-keys-from-ops-to-devs) for
  why that's a problem) and you lose the per-user audit surface.
- **"Hardcode the resource into the agent name."** An agent called
  `medbot-patient-42-reader` collapses agent and resource into one
  string. You can't share policy across patients, and `resource_id`
  becomes redundant.
- **"One agent per request or per user session."** Agents are
  deploy-time records; sessions are runtime records. `connectExisting()`
  on every request is correct — registering a new agent on every
  request is not. The unique-name constraint will serialize you into a
  hot spot.

### Service identities — the edge case that looks like a user

Webhooks, scheduled jobs, and inter-service calls don't have a logged-in
human behind them, but you still want them on the audit trail. Those
bind a **service identity** on the session:

```ts
const session = await agentum.connectExisting("codeforge", {
  user: { service: "cron.nightly-archive", source: "k8s.cronjob" },
});
```

Cedar sees `context.user.trust === "service"` and
`context.user.id === "cron.nightly-archive"`. The audit row writes
`user_id = cron.nightly-archive`, `user_trust = service`. The service
identity is still **not an agent** — the agent is `codeforge`, the
service is the actor-within-the-agent that's running the job.

### Where each role shows up on the wire

| Role | Where you bind it | Where it surfaces |
|---|---|---|
| **Agent** | `admin.bootstrap({ agent: … })`, dashboard, or CLI at deploy time. | `agent_id` in every audit row; `principal` in every Cedar rule. |
| **End-user** | `connect…({ user: { id, email, attributes } })` per session. | `user_email`, `user_id`, `user_trust = "trusted" \| "verified"` in audit; `context.user.*` in Cedar. |
| **Service identity** | `connect…({ user: { service, source } })` per session. | Same columns; `user_trust = "service"`. |
| **Resource** | Derived from request path / body by your middleware. | `resource_id` in audit; path / `context.request_data.*` in Cedar. |

When in doubt, trace the flow: **who is initiating the call?**
(agent or service-identity) — **on whose behalf?** (end-user) — **on
what thing?** (resource). Each answer lands in a different column.

## Production deployment — `connect()` vs `connectExisting()`

A first-week mistake that bites at deploy time: using `connect()` in
production code. `connect()` is two API calls in one — it **registers**
the agent and **opens** a session — and registration is the part that
breaks under any deployment topology that runs more than one process.

### What each call does, on the wire

| SDK call | Server-side calls | Required key role | Side effects |
|---|---|---|---|
| `client.connect({ name, ... })` | `POST /agents` (register, **Admin**) → `POST /sessions/start` (open, **Operator**) | **Admin** | Inserts a row in `agents`. Second call with the same `(tenant_id, name)` returns **409 Conflict** (constraint `agents_tenant_name_key`, see `migrations/027`). |
| `client.connectExisting(agentId, ...)` | `POST /sessions/start` only (**Operator**) | **Operator** | None on the agent record. Idempotent and stateless from the agent's perspective. |
| `admin.bootstrap({ agent, apiKeys, policies, ... })` | All of register + policy upsert + key mint, in one call (**Admin**) | **Admin** | Idempotent: re-running with the same spec upserts in place. Designed for IaC and deploy hooks. |

Code references: `crates/agentum-api/src/routes/agents.rs:146` (register
requires `Admin`), `crates/agentum-api/src/routes/sessions.rs:285`
(start_session requires `Operator`), `crates/agentum-identity/src/registry.rs:221-228`
(409 on UNIQUE violation).

### The golden path

> **Register at deploy time. Connect at request time.**

1. **At deploy time** — register the agent and mint a scoped Operator
   key, in one idempotent call:

   ```ts
   const result = await admin.bootstrap({
     agent: { name: "orders-agent", ownerEmail: "team@acme.com",
              purpose: "gate /api/orders" },
     apiKeys: [{ label: "orders-runtime", role: "operator",
                 agentScope: "__SELF__" }],
   });
   // → result.agent.agentId       (store in env / secret manager)
   // → result.apiKeys[0].plaintextKey  (store in env / secret manager)
   ```

   This runs once per environment — from Terraform `local-exec`, a CI
   deploy step, the dashboard's bulk-import page, or the
   `agentum admin api-keys mint` CLI. It is safe to re-run; idempotent
   upserts return `created: false` on subsequent runs (verified by
   regression test
   `crates/agentum-api/src/lib.rs::bootstrap_idempotent_rerun`).

2. **At request time** — runtime processes connect to the *existing*
   agent using the scoped Operator key:

   ```ts
   const runtime = new AgentumClient({
     baseUrl: process.env.AGENTUM_BASE_URL!,
     apiKey:  process.env.AGENTUM_RUNTIME_KEY!,   // operator, scoped to agentId
   });

   const session = await runtime.connectExisting(
     process.env.AGENTUM_AGENT_ID!,
     { user: { id: req.user.id, email: req.user.email } },
   );
   ```

   The Express / Fastify / NestJS / FastAPI / Django / Flask / Gin /
   Chi / Echo middleware all do this for you when `agentId` is
   configured — see `sdk/typescript/src/frameworks/express/index.ts:289`
   for the canonical wiring (`connectExisting` is preferred whenever
   `identity.agentId` is set; `connect` is the dev-only fallback for
   the no-agentId case).

### Deployment patterns

| Deployment | Where you register | Where you mint runtime key | What runtime calls |
|---|---|---|---|
| **IaC (Terraform / Pulumi / CDK)** | `local-exec` calling `agentum admin api-keys mint` or `bootstrap.ts` once per env | Same `local-exec` (output captured into a Secrets Manager / Vault entry) | `connectExisting()` |
| **CI/CD pipeline** | Bootstrap script in deploy stage (idempotent — safe on every deploy) | Mint once, store in CI's secret store, ship to the deploy target | `connectExisting()` |
| **Dashboard / manual** | Ops registers in `/agents` UI once | Operator copies key from `/api-keys` UI into the team vault (see [Distributing API keys](#distributing-api-keys-from-ops-to-devs)) | `connectExisting()` |
| **Serverless / Lambda / Cloud Run** | Pre-register at deploy; pass `AGENT_ID` via function env | Mint once; store in the platform's secret store | `connectExisting()` (cold-start safe — no agent insert) |
| **Kubernetes Deployment / ECS service** | Bootstrap as a one-off `Job` / `RunTask` before rollout | Inject runtime key as a `Secret` / Secrets Manager ref into the workload | `connectExisting()` (every replica pool independently) |
| **Local dev / prototype** | `connect()` is OK — single process, one agent name | Admin key in `.env` (never commit) | `connect()` (and only here) |

### Anti-patterns

> **`connect()` in any replicated runtime.** Two replicas race on
> `POST /agents`; the loser gets 409. Even when the names are
> deliberately unique per replica (e.g. `agent-${POD_NAME}`), you end up
> with N independent agent records, N separate audit trails, and Cedar
> policies that have to be applied N times. Pick one of the deploy-time
> registration paths above.

> **`connect()` in a Lambda / serverless function.** Cold starts run
> the registration. Within an hour you have hundreds of zombie agents
> (`agent-cold-${invocation_id}` is a common variant) and your
> `/agents` list page hits its pagination limit. The dashboard
> retro-actively cleaning these up is painful — restoration of audit
> trail attribution is impossible after the fact.

> **Admin key in the runtime container.** A leaked Admin key can
> register agents, mutate Cedar policies, mint other API keys, and
> revoke compliance controls. Even if you trust your runtime today, a
> chained vulnerability (RCE → cred theft) goes from "exfiltrate orders
> table" to "delete every Cedar policy and disable HITL gating." Use
> Operator keys at runtime; reserve Admin keys for your IaC / CI
> control plane. See [CI and service keys — scope-lock them](#ci-and-service-keys--scope-lock-them).

> **Calling `client.registerAgent()` from a request handler.** This is
> just `connect()` with extra steps; same failure modes. The TS SDK
> already deprecates `client.registerAgent()` (see
> `sdk/typescript/src/client.ts:492-520` — emits a one-shot
> `console.warn` steering callers to `AgentumAdminClient.agents.register()`).
> Heed it.

### Multi-replica behaviour — what stays shared, what doesn't

When N replicas of the same service each call `connectExisting(agentId)`:

| Property | Behaviour |
|---|---|
| **Cedar policy** | Single `.cedar` file on disk per agent. All replicas evaluate against the same rules; an `admin.policies.builder().apply()` change is picked up after the on-disk file is re-read (Sprint 2.4.1 will add cache invalidation for `update_agent_policy` — currently each replica's `simulate_policy` cache may serve a stale decision for up to its TTL). |
| **Rate limits / quotas** | Enforced per-agent at the gateway, shared across replicas. |
| **Sessions** | One per `connectExisting()` call — independent JWTs, independent session IDs. The framework middleware pools sessions per-replica (LRU, default 16 entries) to avoid minting per request. |
| **Audit trail** | Per-session rows; query by `agent_id` to aggregate across replicas. The `session_id` column lets you tease replicas apart when you need to. |
| **Kill switch** | `POST /agents/:id/kill` revokes the agent across **all** replicas (Operator role; existing endpoint at `crates/agentum-api/src/routes/agents.rs:563`). |
| **API key rotation** | `admin.apiKeys.rotate(keyId)` mints a successor with a 24h grace window (see Sprint 1.2.4). Roll the runtime key through the platform's secret-rotation hook; replicas pick up the new key on next deploy. |

### When `connect()` is actually the right call

- **Local development with a single process** — no replicas, no Lambda
  cold starts, no race. `connect()` saves a step.
- **Throwaway prototypes and notebook demos** — same reasoning.
- **One-off batch jobs that register a brand-new, single-use agent and
  tear it down at the end** — the agent is genuinely ephemeral and you
  *want* a fresh registration row per run.

In every other case the deploy-time registration path is correct.


