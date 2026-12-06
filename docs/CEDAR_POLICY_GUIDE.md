# Cedar Policy Authoring Guide

This is the short, concrete reference for writing Agentum Cedar policies.
It pins the exact action strings, context shape, and Cedar idioms the
runtime emits so policy authors can write rules that agree with live PDP
decisions — and with what `POST /policies/simulate` returns.

Scope: Phase 3 / E2E contract. Frozen: additive changes are allowed;
renames and removals are not.

---

## 1. Canonical action strings

Agentum emits exactly two families of Cedar actions at runtime.

### 1.1 HTTP gateway

Every outbound HTTP call from a managed agent flows through the gateway
enforcer (`crates/agentum-gateway/src/enforcer.rs`), which produces:

| Field    | Value                                              |
|----------|----------------------------------------------------|
| action   | `Agentum::Action::"http.<method_lowercase>"`       |
| resource | `Agentum::Resource::"<host>"` (host only)          |
| context.path | full request path, leading slash, no query     |

Supported methods: `http.get`, `http.post`, `http.put`, `http.delete`,
`http.patch`. Non-standard verbs fall back to `http.<verb_lowercase>`.

Host rules:
- Always lowercased. `API.Example.com` becomes `api.example.com`.
- No scheme, no path, no port — **unless** the port is non-standard, in
  which case the port is part of the resource identifier, e.g.
  `api.internal:8443`. Ports `80` and `443` are never included.

### 1.2 MCP tool calls

Every MCP `tools/call` invocation goes through the MCP enforcer
(`crates/agentum-mcp/src/enforcer.rs::mcp_action_resource`):

| Field    | Value                                        |
|----------|----------------------------------------------|
| action   | `Agentum::Action::"mcp.tool.call"`           |
| resource | `Agentum::Resource::"<tool_name>"`           |

`<tool_name>` is the exact tool name the agent invokes (e.g. `github`,
`stripe_charge`). It must also appear in the agent's `declared_tools`
list — otherwise the enforcer denies before Cedar is even consulted.

In addition to the session-carrier context fields (§2), the MCP enforcer
populates two MCP-specific fields so policies can distinguish same-named
tools across different servers:

| Context field               | Source                                      |
|-----------------------------|---------------------------------------------|
| `context.mcp_server_name`   | Registered server name (from `mcp_servers.name`); omitted when the upstream URL is not registered |
| `context.mcp_server_url`    | Upstream URL from `X-Mcp-Upstream-Url`      |

Use `context.mcp_server_name` to disambiguate same-named tools —
e.g. Jira and GitHub both expose `create_issue`:

```cedar
// Allow ticket creation on Jira only; deny on GitHub.
permit(
  principal == Agentum::Agent::"<uuid>",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"create_issue"
) when { context.mcp_server_name == "jira" };

forbid(
  principal == Agentum::Agent::"<uuid>",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"create_issue"
) when { context.mcp_server_name == "github" };
```

Rules that don't reference `mcp_server_name` match across all servers —
use this form for blanket forbids (e.g. `tool == "nuke_production"`).

> **Deprecated:** the `tool:<name>` action form is still honored by
> `/policies/simulate` for one release with a deprecation warning; the
> runtime enforcer has only ever emitted `mcp.tool.call`. Move existing
> rules to the canonical form.

### 1.3 Wildcard resources (Admin-role shortcut)

When a rule should apply to **any** resource — typically an Admin role
granting blanket access to all MCP tools or HTTP hosts — use Cedar's
`resource is Agentum::Resource` head form instead of an enumerated
`resource == …`:

```cedar
// Admin users can call any MCP tool on any server.
permit(
  principal == Agentum::Agent::"<uuid>",
  action    == Agentum::Action::"mcp.tool.call",
  resource  is Agentum::Resource
) when {
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "admin"
};
```

Forbid-wins evaluation is unchanged: a specific `forbid(… resource ==
Agentum::Resource::"nuke_production")` still blocks admins even when a
wildcard `permit` would otherwise allow it.

In the declarative DSL this is emitted by passing the sentinel `"*"` for
`host` (HTTP) or `tool` (MCP):

```ts
// Declarative equivalent of the rule above.
await admin.policies.applyDeclarative("<uuid>", {
  rules: [{
    kind: "mcp_tool",
    permit: true,
    tool: "*",
    when_user: { kind: "attribute_equals", key: "role", value: "admin" },
  }],
});
```

`"*"` is only recognised as the literal, trimmed sentinel — `"**"` or
`"*.example.com"` still compile to specific resource literals.

### 1.4 Action wildcards (Task 1.4.6 — G30)

Three action-wildcard forms reduce rule count when a single policy should
cover a family of actions:

- **HTTP method wildcard** — set `method: "*"` on an HTTP rule. Compiles
  to `action in [Agentum::Action::"http.get", "http.post", "http.put",
  "http.delete", "http.patch"]`, the five canonical verbs mapped by the
  gateway (`crates/agentum-gateway/src/enforcer.rs::http_action_str`).
  Non-canonical verbs (OPTIONS, HEAD, custom) are *not* covered — use the
  god-mode rule (below) if you need them.
- **God-mode rule** — use the `all_actions` rule kind. Matches any Action
  entity (bare `action` in the scope head) and any `Agentum::Resource`
  (typed-any head). Usually paired with a `when_user` attribute-equals
  guard; an unconditional `permit(all_actions)` would effectively disable
  policy enforcement for the agent.

```cedar
// God-mode admin rule. Covers http.get, http.post, ..., http.head,
// mcp.tool.call, and any future action added server-side.
permit(
  principal == Agentum::Agent::"<uuid>",
  action,
  resource  is Agentum::Resource
) when {
  context has user &&
  context.user.attributes has "role" &&
  context.user.attributes["role"] == "admin"
};
```

```ts
// Declarative equivalents.
await admin.policies
  .builder("<uuid>")
  // 1. "any HTTP verb" — specific wildcard, no MCP coverage.
  .permitHttp({ method: "*", host: "api.example.com" })
  // 2. god-mode — any action, any resource.
  .permitAny({
    whenUser: { attributeEquals: { key: "role", value: "admin" } },
  })
  .apply();
```

### 1.5 RBAC role shortcuts (Task 1.4.6 — G31)

Instead of writing one rule per role × action, declare roles once and let
the server expand them. Every role pattern compiles to a concrete rule
with an injected `when_user` clause:

```ts
await admin.policies
  .builder("<uuid>")
  .role("admin", { allow: "*" })
  .role("developer", {
    allow: [
      "http.get:*/*",
      "http.post:api.codeforge.io/api/repos/*/files",
    ],
    deny: ["http.post:api.codeforge.io/api/repos/*/prs/*/merge"],
  })
  .role("viewer", { allow: ["http.get:*/*"] })
  // default is "role"; override for tenants whose SSO uses a different key
  .userRoleField("role")
  .apply();
```

**Pattern grammar** (one entry in `allow` / `deny`):

| Pattern                                  | Meaning                                    |
|------------------------------------------|--------------------------------------------|
| `"*"` (bare, as the **whole** list)      | God-mode: any action, any resource         |
| `"http.<verb>:<host>[/<path>]"`          | Specific HTTP rule                         |
| `"http.*:<host>[/<path>]"`               | Any HTTP verb on that host                 |
| `"mcp.tool.call:<server>::<tool>"`       | MCP tool on a specific server              |
| `"mcp.tool.call:*::<tool>"`              | MCP tool on ANY server                     |
| `"mcp.tool.call:<tool>"` (no `::`)       | Short form of the above                    |
| `"mcp.*:..."`                            | Synonym of `"mcp.tool.call:..."`           |

**Target splitting rules:**

- HTTP: `<host>` is everything before the first `/`; the remainder
  (including the leading slash) becomes `path_like`. `host: "*"` selects
  the resource-wildcard head; `path == "*"` (the literal trimmed string)
  is dropped — a bare wildcard path carries no additional constraint.
- MCP: `<server>::<tool>` splits on `::`; either side may be `"*"` for
  "any". A target with no `::` is treated as a bare tool name and server
  is omitted (any server).
- `::` (not single `:`) is used for server/tool split because tool names
  commonly contain `/` (e.g. `linear/create_issue`).

Every expanded rule carries a `context.user.attributes[<role_field>] ==
"<role_name>"` guard, so a caller without a `role` attribute falls through
to deny-by-default.

### 1.6 Request body fields in Cedar context (Task 1.4.8 — G38)

Framework middleware can surface developer-extracted request-body fields
as `context.request_data` so Cedar policies gate on business-level values
such as claim amount, transfer destination, or priority tier. The
canonical example:

> "Insurance claims over $10,000 require dual approval."

#### DSL-side (TypeScript)

```ts
import { AgentumAdminClient } from "@lupid/agentum-sdk";

const admin = new AgentumAdminClient({ baseUrl, apiKey });

await admin.policies.builder("agent-claims-service")
  .permitHttp({
    method: "POST",
    host: "claims.example.com",
    whenUser: { trustEquals: "verified" },
    whenContext: { fieldGreaterThan: { field: "amount", value: 10000 } },
  })
  .apply();
```

#### Compiled Cedar

```cedar
permit(
  principal == Agentum::Agent::"agent-claims-service",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"claims.example.com"
) when {
  context has user && context.user.trust == "verified" &&
  context has request_data &&
  context.request_data has "amount" &&
  context.request_data["amount"] > 10000
};
```

#### Variants

| DSL variant                                  | Cedar operator | Value type    |
|----------------------------------------------|----------------|---------------|
| `{ fieldEquals: { field, value } }`          | `==`           | string        |
| `{ fieldNotEquals: { field, value } }`       | `!=`           | string        |
| `{ fieldGreaterThan: { field, value } }`     | `>`            | int64 (Long)  |
| `{ fieldLessThan: { field, value } }`        | `<`            | int64 (Long)  |

Cedar's only numeric type is `Long` (signed 64-bit integer) — fractional
values are rejected at context construction. Pass integers.

#### How the value reaches Cedar

The middleware's `contextFromBody` callback (Sprint 1.5 framework
middleware) extracts the fields and forwards them as a record under the
`request_data` key. The SDK composes that into `context.request_data =
{...}` and includes it in the `/policies/simulate` call.

The 3-part `has` guard the DSL emits is load-bearing: a caller that
bypasses the middleware (or a middleware that chose not to extract that
field) deterministically fails the clause closed rather than raising a
Cedar "record has no attribute" error.

**Security note:** `contextFromBody` is developer-specified, never
automatic body forwarding. Only fields the caller explicitly extracts
land in `context.request_data`; the policy audit trail records them.

---

## 2. Context shape

Every Cedar evaluation (gateway, sidecar PDP, `/policies/simulate`)
receives a record-valued context with these fields:

```cedar
{
  // Session carrier — always present
  session_id      : String,
  trust_level     : String,    // "low" | "medium" | "high"
  session_active  : Boolean,

  // HTTP only
  path            : String,    // full request path, leading slash

  // Optional — present iff the SDK bound a user at connect() time
  user : {
    id         : String,
    email      : String,
    trust      : String,                    // "trusted" | "verified"
    attributes : Record<String, String>     // always present when `user` is
  },

  // Optional — present iff the framework middleware's `contextFromBody`
  // callback extracted developer-supplied body fields (Task 1.4.8 — G38).
  // Always omitted by the runtime gateway proxy path (body content is not
  // auto-forwarded).
  request_data : Record<String, Any>
}
```

### 2.1 Testing presence of `user`

The runtime **omits** the `user` key entirely when the session was minted
without user binding. Write policies that gate on user attributes with
`context has user`:

```cedar
when {
  context has user &&
  context.user.email like "*@example.com"
}
```

A bare `context.user.email` reference on a session without user binding
evaluates to "record has no attribute" and denies — which is the default
you want, but `has user` makes intent explicit.

### 2.2 Trust levels

- `trusted` — webapp backend asserted `{id,email,attributes}`. The
  backend holds an Agentum API key; Agentum trusts the assertion on the
  basis of the key.
- `verified` — SDK forwarded an end-user JWT; Agentum verified signature,
  `exp`, `aud`, `iss` against the tenant's IdP (`tenant_idp_config`).

Use `context.user.trust == "verified"` to gate write operations on
IdP-verified sessions only. The worked example below shows this pattern.

---

## 3. Path globbing

Cedar's `like` is intentionally restricted — simpler than regex, easy to
audit. `*` matches any sequence of characters including `/`. There is no
`?`, no character classes, no anchoring (the pattern must match the full
string).

| Pattern                  | Matches                          | Does not match            |
|--------------------------|----------------------------------|---------------------------|
| `"/api/orders/*"`        | `/api/orders/42`, `/api/orders/` | `/api/orders` (no slash)  |
| `"/api/*/profile"`       | `/api/alice/profile`             | `/api/profile`            |
| `"/api/orders/\*"`       | literal `/api/orders/*`          | `/api/orders/42`          |

Break complex path logic into multiple `permit` statements rather than
one giant glob. Policies compose by union — any matching `permit` allows
the action unless a `forbid` overrides it.

---

## 4. Worked example — SDK call to Cedar rule

A webapp wraps an agent that queries an internal orders API on behalf of
its signed-in users. Rule: only `*@example.com` users, only the orders
prefix, only `GET`.

### 4.1 SDK side (TypeScript)

```ts
import { connect } from "@lupid/agentum-sdk";

const session = await connect({
  name: "orders-agent",
  ownerEmail: "team@example.com",
  purpose: "read customer orders",
  user: {
    id: alice.id,
    email: alice.email,                 // "alice@example.com"
    attributes: { role: "support" },    // optional
  },
});

await session.fetch("https://api.internal.example.com/api/orders/42");
// Gateway evaluates:
//   action   = http.get
//   resource = api.internal.example.com
//   context.path = "/api/orders/42"
//   context.user = { id, email, trust: "trusted", attributes }
```

### 4.2 Cedar rule

```cedar
permit(
  principal == Agentum::Agent::"11111111-2222-3333-4444-555555555555",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"api.internal.example.com"
) when {
  context.path like "/api/orders/*" &&
  context has user &&
  context.user.email like "*@example.com"
};
```

### 4.3 Validate with simulate

```bash
curl -X POST http://localhost:8080/api/v1/policies/simulate \
  -H "X-Agentum-Operator: $OP_HEADER" \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "11111111-2222-3333-4444-555555555555",
    "action":   "http.get",
    "resource": "api.internal.example.com",
    "context":  { "path": "/api/orders/42" },
    "user":     { "id": "u-1", "email": "alice@example.com", "trust": "trusted" }
  }'
```

Expected response:

```json
{ "outcome": "Allow", "rule_id": "policy0", "reason": null }
```

Flip `email` to `mallory@attacker.dev` → `outcome: "Deny"`. Flip
`context.path` to `/api/invoices/9` → `outcome: "Deny"`. The simulate
surface is the authoring feedback loop; the write surface stays on the
dashboard (D1).

---

## 5. Upgrading an MCP rule to the canonical action

Old:
```cedar
permit(
  principal == Agentum::Agent::"<uuid>",
  action    == Agentum::Action::"tool:github",
  resource
);
```

New:
```cedar
permit(
  principal == Agentum::Agent::"<uuid>",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"github"
);
```

The runtime enforcer always produced `mcp.tool.call`; the old form only
ever "worked" in simulate. Rules installed in production with the old
action string were silent no-ops — update them.

---

## 6. References

- `policies/templates/default_http_api.cedar.tmpl` — path-gated HTTP starter
- `policies/templates/default_observe_permit.cedar.tmpl` — observe-mode starter
- Cedar language reference: <https://docs.cedarpolicy.com/policies/syntax-policy.html>
- Cedar `like` operator: <https://docs.cedarpolicy.com/policies/syntax-operators.html#operator-like>
