# GitOps policy bundle mode (Sprint 3.1)

Opt-in per-tenant mode where Agentum sources all Cedar policies and MCP
server metadata from a signed HTTPS tarball instead of direct API writes.
Every policy change goes through your git repo's review flow; Agentum
polls for new commits and applies them atomically.

**Status:** Shipping in Sprint 3.1. HTTPS bundle pulls only — git2-rs
and push-based webhooks are deferred to a follow-up sprint.

## When to use bundle mode

- Regulated deployments where every policy change must have a signed
  commit + PR review trail.
- Multi-environment setups (dev / staging / prod) where policies must
  be identical across stacks — the bundle tarball is the single source
  of truth.
- Teams already using OPA bundles or Cedar CLIs and want Agentum to
  fit into their existing GitOps pipeline.

**Don't use bundle mode if:**
- You want to change policies from the dashboard's visual builder —
  all write APIs (including the builder) return 423 in bundle mode.
- Your tenant has many agents and the operator team wants per-agent
  authorship (bundle mode is tenant-wide: one bundle → all agents).

## Bundle layout

```
bundle.tar.gz
├── bundle.yaml              # required manifest (commit_sha, format_version)
├── policies/
│   ├── <agent_uuid>.cedar   # one file per agent in the tenant
│   └── ...
└── mcp/
    ├── <name>.yaml          # one file per MCP server (metadata only)
    └── ...
```

### `bundle.yaml` manifest

```yaml
commit_sha: abc123def            # required — your git commit SHA
format_version: 1                # required (only 1 supported today)
description: Q2 compliance floor # optional human-readable note
author: alice@example.com        # optional informational
```

### `policies/<agent_uuid>.cedar`

Standard Cedar source. Must parse — the applier runs
`state.policy.validate_policy_syntax()` before writing to disk, so a
malformed rule fails the entire apply without side effects.

### `mcp/<name>.yaml`

Metadata only. **Never commit secrets** — `api_key` and
`oauth_client_secret` are rejected at parse time with
`mcp manifest parse error: ... must not contain api_key`.

```yaml
name: github
url: https://mcp.example.com/github
description: GitHub MCP
auth_type: bearer
auth_header_name: Authorization
# secrets come from an external secrets manager:
credential:
  source: aws_sm               # aws_sm | hashicorp | azure_kv
  reference: arn:aws:secretsmanager:us-east-1:123:secret:github
  cache_ttl_seconds: 600
```

## Enabling bundle mode

```bash
curl -X PUT https://agentum.example.com/api/v1/admin/tenant-settings/$TENANT_ID \
  -H "Content-Type: application/json" \
  -H "X-Agentum-Operator: $OPERATOR_HEADER" \
  -d '{
        "policy_source": "bundle",
        "policy_bundle_url": "https://github.com/acme/policies/releases/latest/download/bundle.tar.gz",
        "policy_bundle_auth_token": "ghp_xxx"
      }'
```

From the TypeScript SDK:

```ts
const admin = new AgentumAdminClient({ baseUrl, apiKey });
await admin.policyBundle.sync(tenantId);           // manual pull
await admin.policyBundle.sync(tenantId, { force: true }); // re-apply even if SHA unchanged
```

## What bundle mode locks down

While `policy_source='bundle'`, every mutating API returns
`423 Locked` with a typed body:

```json
{ "error": "tenant is in GitOps bundle mode; ...", "code": "bundle_read_only" }
```

Affected routes:

- `PUT /policies/:agent_id` (manual Cedar)
- `POST /policies/declarative/:agent_id` (declarative DSL)
- `POST /policies/import-openapi` (OpenAPI import, persist path only —
  `dry_run: true` is still allowed)
- `POST /admin/bootstrap`
- `POST /mcp/servers`, `PUT /mcp/servers/:id`, `DELETE /mcp/servers/:id`
- `POST /mcp/servers/:id/access`, `DELETE /mcp/servers/:id/access/:agent`
- `POST /policies/proposals`

SDK clients can distinguish `bundle_read_only` from `proposal_required`
by matching the typed `code` field — both surface as 423 on the wire
but have different remediation.

## Sync cadence

- A background scheduler runs every **30 seconds** per process (every
  replica pulls independently — idempotent via `last_commit`
  short-circuit).
- Operators can force an immediate pull via
  `POST /admin/policy-bundle/sync/:tenant_id` (or
  `admin.policyBundle.sync()` in the SDK).
- When the remote `commit_sha` matches the tenant's persisted
  `policy_bundle_last_commit`, the sync is a no-op (`no_change: true`).

Scheduler failures are logged but never panic; each failure updates
`tenant_settings.policy_bundle_last_error` so the dashboard can render
"last sync failed because ..." without tailing container logs.

## Audit trail

Every successful apply emits an audit event:

```json
{
  "event_type": "bundle_applied_from_commit",
  "tool": "bundle_applied_from_commit",
  "tenant_id": "...",
  "actor": "op:alice@example.com",   // or "system:bundle_puller" on scheduled sync
  "resource": "bundle://https://github.com/.../bundle.tar.gz",
  "resource_id": "<tenant_id>",
  "detail": {
    "commit_sha": "abc123def",
    "bundle_sha256": "...",
    "url": "https://github.com/.../bundle.tar.gz",
    "agents_updated": 3,
    "agents_unchanged": 7,
    "agents_removed": 1,
    "mcp_servers_updated": 2,
    "duration_ms": 210,
    "trigger": "manual"               // or "scheduled"
  }
}
```

## Rollback

- Revert the offending commit in your git repo.
- The next scheduled sync (≤30 s) picks up the revert commit and applies
  the previous policy shape.
- For immediate rollback, trigger a manual sync with `force: true`.

## Limitations in this first cut

- **HTTPS tarball only.** git2-rs integration and push-based webhooks
  (e.g. GitHub webhook handler → sync) are deferred to a follow-up.
- **MCP delete not propagated.** The applier upserts every server in
  the bundle but does not delete servers present in the DB but absent
  from the bundle. Operators who want strict bundle-as-truth behaviour
  can delete stale servers via the admin API, then switch to bundle
  mode.
- **Single bundle per tenant.** Multi-bundle composition (e.g. a
  `base.cedar` + per-agent overrides) isn't supported — merge client-side
  before uploading.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| Dashboard shows `policy_bundle_last_error` | Inspect the error — usually an HTTPS 4xx, malformed manifest, or a cedar syntax error in a `.cedar` file. |
| Sync succeeds but policy isn't reloaded | Check the audit event — if `agents_updated=0` and `agents_unchanged>0` the bundle already matches on-disk state. Use `?force=true` to re-apply. |
| Direct PUT returning 423 | Confirm `effective_policy_source=="bundle"` via `GET /admin/tenant-settings/:tenant_id`. To disable bundle mode: `PUT {"policy_source":"api"}`. |
| Bundle SHA mismatch | The HTTPS puller verifies against any `sha256_hex` pin passed to `BundleSource`. The UI doesn't expose this yet; pin via CI if you need reproducible deploys. |
