# Authorization

Agentum uses three complementary authorization mechanisms: **Cedar policy evaluation** (the primary gate), **capability tokens** (pre-authorized scoped grants), and **human-in-the-loop (HITL)** approval for high-risk operations.

---

## Cedar Policy Engine

Cedar is a formally verifiable authorization language developed by AWS. Key properties:

- **Always terminates:** Cedar evaluation is proven to complete (no infinite loops)
- **Deny overrides:** A `forbid` statement always wins over any `permit`
- **Formally analyzable:** Policies can be checked with SMT solvers (Z3)
- **Sub-millisecond evaluation:** Typical policy set evaluates in <1ms

### Decision Logic

```
For each request (principal, action, resource):
  1. Collect all permit policies that match
  2. Collect all forbid policies that match
  3. If any forbid matches: DENY (regardless of permits)
  4. If at least one permit matches and no forbids: ALLOW
  5. If no permit matches: DENY (implicit deny)
```

### Policy Set Structure

Each agent has one policy file at `policies/cedar/{agent_id}.cedar`. A policy file can contain multiple `permit` and `forbid` statements.

### Writing Effective Policies

**Principle of least privilege:**
```cedar
// Start with explicit permits for known-good operations
permit(
  principal == Agentum::Agent::"my-agent-uuid",
  action == Agentum::Action::"http.get",
  resource == Agentum::Resource::"api.openai.com"
);

// Add explicit forbids for sensitive operations
forbid(
  principal == Agentum::Agent::"my-agent-uuid",
  action == Agentum::Action::"http.delete",
  resource
);
```

**Defense in depth — deny-all baseline:**
```cedar
// Explicit deny-all at the start; then add specific permits below
// Note: an implicit deny-all is already the Cedar default
// But explicit forbid ensures even future permits won't override

forbid(principal, action, resource)
when { principal == Agentum::Agent::"untrusted-agent-uuid" };
```

---

## RBAC for Operators

The dashboard uses RBAC with four roles:

| Role | Permissions |
|---|---|
| `viewer` | Read all data: GET endpoints only |
| `operator` | All viewer + agent lifecycle actions (kill, suspend, rotate, HITL) |
| `admin` | All operator + user management, policy management, vault admin |
| `superadmin` | All admin + tenant management, cross-tenant access |

Role is enforced at two levels:
1. **HMAC header:** Role is included in the signed payload — cannot be forged
2. **Route handler:** Every handler checks `ctx.role >= required_role`

### Scoped roles and Launcher-key minting (N5)

Workspaces and projects add scoped roles (`WorkspaceOwner` / `WorkspaceAdmin` /
`WorkspaceEditor` / `WorkspaceViewer`, `ProjectAdmin` / `ProjectEditor` /
`ProjectViewer`) resolved to a set of fine-grained actions by
`crates/agentum-api/src/middleware/scope_access.rs` (`effective_actions`).
Two actions matter for API keys:

| Action | Plane | Held by | Gates |
|---|---|---|---|
| `ProjectKeyManage` | project | ProjectAdmin, ProjectEditor (mirrors `ProjectPoliciesWrite`), workspace admin roles, tenant admins | listing / revoking project keys; minting **agent-scoped** keys (`purpose = agent`) |
| `WorkspaceProjectEnrol` | workspace | WorkspaceOwner, WorkspaceAdmin, WorkspaceEditor, tenant admins (cascade). **Not** WorkspaceViewer, ProjectAdmin, ProjectEditor, ProjectViewer | `POST /launcher/enrol-token`, `POST /device/enroll` on behalf of an operator, and minting a **Launcher** key (`purpose = launcher_enrol`) from the project API Keys page |

**Intentional behaviour change:** minting a *Launcher* key from the project
**API Keys** page (`POST /api/v1/workspaces/:ws/projects/:p/api-keys` with
`"use_case": "launcher"`) requires `WorkspaceProjectEnrol`, not just `ProjectKeyManage`.
A user who is only ProjectAdmin or ProjectEditor therefore receives
`403 PermissionDenied: project launcher key: workspace.project.enrol on project <id>`
even though they can mint agent-scoped keys for the same project. Rationale
(`routes/admin_keys.rs::authorize_launcher_key_mint`): a launcher key enrols
devices and can address every agent the project's launcher governs, so it is
held to the same bar as the enrol-token endpoint. To let a project-level
admin mint Launcher keys, grant them a workspace-plane role (WorkspaceEditor
suffices) rather than widening `ProjectKeyManage`.

---

## Capability Tokens

Capability tokens bypass full Cedar evaluation for pre-authorized operations:

```
Capability token = HMAC-SHA256({agent_id}|{action}|{resource}|{exp}, CAPABILITY_SECRET)
```

**Advantages:**
- No database lookup required for verification
- Sub-microsecond HMAC validation (vs Cedar's measured ~17 µs p50 for 1-rule eval, ~73 µs p50 for 50-rule realistic eval; see [docs/architecture/PDP_LATENCY_BASELINE.md](../architecture/PDP_LATENCY_BASELINE.md))
- Useful for batch operations or pre-planned task execution

**Limitations:**
- Cannot be revoked (until expiry)
- Does not log individual decisions (only issuance is logged)
- Must be kept secret (possession = authorization)

**Use case:** Agent A needs to perform 1000 write operations in the next hour. Issue a capability token valid for that action + resource for 1 hour. Agent A uses the token for all 1000 operations without Cedar overhead.

---

## Human-in-the-Loop (HITL)

### When to Use HITL

Configure HITL in Cedar for operations that:
- Have irreversible consequences (bulk delete, financial transactions)
- Involve sensitive resources (production databases, customer PII)
- Occur infrequently enough that human review is practical

### Timeout Strategy

| Operation Risk | Recommended Timeout |
|---|---|
| High volume, low risk | No HITL |
| Moderate risk, frequent | 30-second timeout with auto-deny |
| High risk, infrequent | 5-minute timeout with pager alert |
| Critical / irreversible | No timeout — require explicit decision |

### HITL Decision Record

Every HITL decision is recorded in the audit trail with:
- `decided_by`: operator email
- `reason`: operator-provided explanation
- `decided_at`: timestamp

This creates a human-in-the-loop accountability chain suitable for compliance evidence.

---

## Authorization Decision Pipeline

```
Request arrives at gateway
    │
    ▼
1. JWT verification (authn)
    ├─ Valid → extract agent_id, jti
    └─ Invalid → 401, audit event: auth.error

    │
    ▼
2. Revocation check (XOR8 bloom filter)
    ├─ Not revoked → continue
    └─ Revoked → 401, audit event: auth.error

    │
    ▼
3. Tunnel memo cache check
    ├─ Hit (same generation) → return cached decision
    └─ Miss → continue to Cedar

    │
    ▼
4. Cedar policy evaluation
    ├─ Allow, no HITL required → proceed to step 6
    ├─ Allow, HITL required → step 5
    └─ Deny → 403, audit event: auth.deny

    │
    ▼
5. HITL approval gate (if required)
    ├─ Approved → proceed to step 6
    ├─ Denied → 403, audit event: hitl.denied
    └─ Timeout → 403, audit event: hitl.expired

    │
    ▼
6. Data classification (Aho-Corasick PII scan)
    └─ Redact PII if found

    │
    ▼
7. Audit log (async, zero latency)

    │
    ▼
8. Forward to upstream
```

---

## Threat Model

### Threats Addressed

| Threat | Mitigation |
|---|---|
| Rogue agent accessing unauthorized resources | Cedar policy gate + audit |
| Compromised agent JWT | Revocation blocklist (kill switch) |
| Agent impersonation | Ed25519 signature verification |
| PII exfiltration | Aho-Corasick body scanning + redaction |
| Unregistered AI agents | Shadow agent detection |
| Policy bypass | HMAC-signed operator headers (cannot forge policy changes) |
| Replay attacks | 5-minute HMAC time windows |
| Credential theft | AES-256-GCM encryption at rest + ephemeral leases |

### LLM Tool Call Authorization

The LLM filter adds a second enforcement layer for tool calls returned by LLM APIs:

```cedar
// Allow specific tools
permit(
  principal == Agentum::Agent::"my-agent-id",
  action in [
    Agentum::Action::"tool:get_weather",
    Agentum::Action::"tool:search_docs"
  ],
  resource
);

// Block dangerous tools (forbid always wins)
forbid(
  principal == Agentum::Agent::"my-agent-id",
  action == Agentum::Action::"tool:delete_database",
  resource
);
```

**Two-gate evaluation per tool call:**
1. **Gate 1: declared_tools** — is the tool in the JWT's `allowed_tools` claim? (wildcard: `stripe.*`, `*`)
2. **Gate 2: Cedar policy** — does `Agentum::Action::"tool:<name>"` pass? (~200ns cached, ~0.5ms uncached)

If either gate denies, the tool call is stripped from the LLM response before the agent sees it.

### Threats NOT Addressed

| Threat | Notes |
|---|---|
| Prompt injection attacks | Agentum enforces at HTTP level, not semantic level |
| Supply chain attacks | Out of scope for Agentum |
| Insider threats (operators) | Audit trail provides accountability but not prevention |
| Physical server compromise | Standard infrastructure security |
