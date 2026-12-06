import { Page } from "@playwright/test"

import { ALL_ACTIONS } from "@/lib/actions"
import type { MeEffectiveActionsResponse } from "@/lib/types"

/** Intercept all /api/v1/* calls and return empty-but-valid responses so
 *  smoke tests don't require a live Rust backend. */
export async function mockApi(page: Page) {
  // More specific routes must be registered first (Playwright matches last-registered first).
  // /agents/stats must come before the general /agents** wildcard.
  await page.route("**/api/v1/agents/stats**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }),
    })
  })
  await page.route("**/api/v1/agents**", (route) => {
    const url = route.request().url()
    if (url.includes("/agents/stats")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ active: 2, suspended: 0, quarantined: 0, decommissioned: 0, total: 2 }),
      })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          agents: [
            { agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "Alice Agent", status: "active", owner_email: "alice@example.com", purpose: "Test", framework: "langchain", declared_tools: [], data_classes: [], trust_level: "medium", version: 1, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", last_active: null, tenant_id: "00000000-0000-0000-0000-000000000001" },
            { agent_id: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", name: "Bob Agent", status: "active", owner_email: "bob@example.com", purpose: "Test", framework: "custom", declared_tools: [], data_classes: [], trust_level: "medium", version: 1, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", last_active: null, tenant_id: "00000000-0000-0000-0000-000000000001" },
          ],
          total: 2,
        }),
      })
    }
  })
  await page.route("**/api/v1/audit**", (route) => {
    const method = route.request().method()
    const url = route.request().url()
    if (method === "POST") {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ pruned: 0, older_than_days: 90 }) })
    } else if (url.includes("/timeline")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ buckets: [], total_events: 0 }) })
    } else {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ events: [], total: 0 }) })
    }
  })
  await page.route("**/api/v1/analytics**", (route) => {
    const url = route.request().url()
    if (url.includes("/event-volume")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ buckets: [], total: 0 }) })
    } else if (url.includes("/top-agents")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [] }) })
    } else if (url.includes("/risk-distribution")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ histogram: [] }) })
    } else {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({}) })
    }
  })
  await page.route("**/api/v1/alerts**", (route) => {
    const url = route.request().url()
    if (url.includes("/alerts/dlq")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ dlq: [], total: 0 }) })
    } else {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ alerts: [], total: 0, unacked_count: 0 }) })
    }
  })
  // R25 — the authoritative DSL catalog the redesigned rule builder
  // renders every picker from. Realistic shape (event_types incl.
  // tool_call, the 9 fields w/ enum_values, ops/metrics/planes), mirrors
  // crates/agentum-api/src/routes/alert_rules.rs::rule_schema. Registered
  // BEFORE the `/alert-rules/[^/]+$` single-rule regex specs add, so the
  // exact `/alert-rules/schema` path resolves here (last-registered wins
  // overall; specs that need a different schema register their own).
  await page.route("**/api/v1/alert-rules/schema", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        event_types: [
          "tool_call",
          "mcp_tool_deny",
          "auth_failed",
          "policy_deny",
          "policy_allow",
          "login",
          "prompt",
          "mcp_session",
        ],
        fields: [
          {
            name: "event_type",
            type: "enum",
            label: "Event type",
            description: "The audit event type the rule matches on.",
            enum_values: [
              "tool_call",
              "mcp_tool_deny",
              "auth_failed",
              "policy_deny",
              "policy_allow",
              "login",
              "prompt",
              "mcp_session",
            ],
          },
          {
            name: "severity",
            type: "enum",
            label: "Severity",
            description: "Audit-event severity level.",
            enum_values: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
          },
          {
            name: "outcome",
            type: "enum",
            label: "Outcome",
            description:
              "Whether the governed action was allowed, denied, or errored.",
            enum_values: [
              "allow",
              "deny",
              "denied",
              "blocked",
              "error",
              "usage",
              "observed",
              "allowed",
            ],
          },
          {
            name: "risk_score",
            type: "number",
            label: "Risk score",
            description: "0.0–1.0",
          },
          {
            name: "agent_id",
            type: "id",
            label: "Agent ID",
            description: "The agent that produced the event.",
          },
          {
            name: "tenant_id",
            type: "id",
            label: "Tenant ID",
            description: "The tenant the event belongs to.",
          },
          {
            name: "user_id",
            type: "string",
            label: "User ID",
            description: "The end-user associated with the event, if any.",
          },
          {
            name: "tool",
            type: "string",
            label: "Tool",
            description: "The tool / MCP tool name involved in the event.",
          },
          {
            name: "resource",
            type: "string",
            label: "Resource",
            description: "The resource the action targeted.",
          },
        ],
        detail_prefix: "detail.",
        ops: [
          { value: "eq", label: "is" },
          { value: "neq", label: "is not" },
          { value: "in", label: "is any of" },
          { value: "not_in", label: "is none of" },
          { value: "contains", label: "contains" },
          { value: "regex", label: "matches regex" },
          { value: "gt", label: "greater than" },
          { value: "gte", label: "greater than or equal" },
          { value: "lt", label: "less than" },
          { value: "lte", label: "less than or equal" },
        ],
        metrics: [
          { value: "count", label: "Count of events", needs_arg: false },
          {
            value: "distinct_count",
            label: "Distinct count of a field",
            needs_arg: true,
            arg_label: "Field to count unique values of",
          },
          { value: "avg_risk", label: "Average risk score", needs_arg: false },
          { value: "deny_rate", label: "Deny rate (%)", needs_arg: false },
          {
            value: "p_risk",
            label: "Risk percentile",
            needs_arg: true,
            arg_label: "Percentile 0–1 (e.g. 0.95)",
          },
        ],
        planes: [
          { value: "auto", label: "Automatic (recommended)" },
          { value: "streaming", label: "Real-time streaming" },
          { value: "scheduled", label: "Scheduled query" },
        ],
        detail_keys: {
          llm_prompt_observed: [
            {
              path: "detail.messages",
              label: "Prompt messages",
              type: "text",
              desc: "Truncated prompt text (SDK llm_prompt_observed only).",
            },
            {
              path: "detail.model",
              label: "Model",
              type: "string",
              desc: "Requested model id.",
            },
          ],
          tool_call: [
            {
              path: "detail.tool_name",
              label: "Tool name",
              type: "string",
              desc: "Invoked tool name.",
            },
          ],
          mcp_tool_deny: [
            {
              path: "detail.reason",
              label: "Deny reason",
              type: "text",
              desc: "Why the MCP tool call was denied.",
            },
          ],
        },
      }),
    })
  })
  // R25 — server-authoritative live log-match preview. The builder's
  // RuleLogMatchPreview makes ONE POST here per (debounced) draft. A
  // realistic {matched,total,window,samples} so the panel renders in
  // smoke/builder specs without error. Specs that need a specific
  // count or a 500 register their own handler AFTER mockApi().
  await page.route("**/api/v1/alert-rules/preview", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        matched: 2,
        total: 5,
        window: { from: "2026-05-16T00:00:00Z", to: "2026-05-16T01:00:00Z" },
        samples: [
          {
            event_id: "ev-1",
            ts: "2026-05-16T00:10:00Z",
            event_type: "tool_call",
            agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            tool: "bash",
            outcome: "deny",
            resource: null,
          },
          {
            event_id: "ev-2",
            ts: "2026-05-16T00:20:00Z",
            event_type: "tool_call",
            agent_id: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
            tool: "curl",
            outcome: "deny",
            resource: null,
          },
        ],
      }),
    })
  })
  await page.route("**/api/v1/hitl**", (route) => {
    // Real backend returns { requests: [...], count: N } — frontend reads data.requests.
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ requests: [], count: 0 }),
    })
  })
  await page.route("**/api/v1/sessions**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ sessions: [], total: 0 }),
    })
  })
  await page.route("**/api/v1/shadow**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ shadow_agents: [], total: 0 }),
    })
  })
  await page.route("**/api/v1/posture**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        total_agents: 0,
        active_agents: 0,
        suspended_agents: 0,
        quarantined_agents: 0,
        decommissioned_agents: 0,
        policy_allow_24h: 0,
        policy_deny_24h: 0,
        unacked_alerts: 0,
        pending_hitl: 0,
        shadow_agents: 0,
      }),
    })
  })
  await page.route("**/api/v1/orphans**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ orphans: [], total: 0 }),
    })
  })
  await page.route("**/api/v1/policies**", (route) => {
    const url = route.request().url()
    const method = route.request().method()
    if (method === "POST" && url.includes("/simulate")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ outcome: "Allow", rule_id: "permit-all", reason: "Matched permit rule" }),
      })
    } else if (method === "POST" && url.includes("/reload")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ reloaded: true }) })
    } else if (method === "GET" && url.includes("/policies/proposals")) {
      // Proposal list — distinct shape `{ proposals: [], total }`. Must
      // come BEFORE the single-policy fallback below, otherwise the
      // path `/policies/proposals?status=pending` is interpreted as a
      // single-policy fetch for an agent named "proposals", and the
      // dashboard's `.proposals.length` access on the returned
      // `{agent_id, policy}` shape throws.
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ proposals: [], total: 0 }),
      })
    } else if (method === "GET" && url.includes("/policies/active/")) {
      // Active-policy snapshot — `{ policy_hash, generation, policy_count, is_tenant_specific }`.
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          policy_hash: "0".repeat(64),
          generation: 1,
          policy_count: 0,
          is_tenant_specific: true,
        }),
      })
    } else if (method === "GET" && url.includes("/policies/")) {
      // Single policy fetch for a specific agent
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", policy: 'permit(\n  principal,\n  action,\n  resource\n);' }),
      })
    } else if (method === "PUT") {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ saved: true }) })
    } else if (method === "GET") {
      // List loaded policy files
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          policies: [
            { name: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.cedar", size_bytes: 256 },
            { name: "default.cedar", size_bytes: 512 },
            { name: "mcp.cedar", size_bytes: 2048 },
          ],
          total: 3,
        }),
      })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ policies: [], total: 0 }),
      })
    }
  })
  await page.route("**/api/v1/health**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ status: "ok" }),
    })
  })
  await page.route("**/api/v1/compliance**", (route) => {
    const url = route.request().url()
    if (url.includes("/framework-mapping")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          frameworks: [],
          generated_at: new Date().toISOString(),
        }),
      })
    } else if (url.includes("/governance-score") || url.includes("/governance-report")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          score: 0,
          categories: [],
          total_active_agents: 0,
          window_days: 30,
          generated_at: new Date().toISOString(),
        }),
      })
    } else if (url.includes("/agent-gaps")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ agents: [], total: 0 }),
      })
    } else if (url.includes("/soc2") || url.includes("/pci-dss") || url.includes("/hipaa")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          framework: "soc2",
          controls: [],
          compliance_pct: 0,
          generated_at: new Date().toISOString(),
        }),
      })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          report_type: "full",
          generated_at: new Date().toISOString(),
          evidence: { summary: [], high_risk_events: [] },
        }),
      })
    }
  })
  await page.route("**/api/v1/vault**", (route) => {
    const method = route.request().method()
    const url = route.request().url()
    if (method === "POST" && url.includes("/vault/credentials")) {
      route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({ cred_id: "test-cred-id", agent_id: "test-agent-id", service_name: "test-service", cred_type: "api_key", stored: true }),
      })
    } else if (method === "POST" && url.includes("/vault/issue")) {
      route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          lease_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
          value: "sk_test_mock_value",
          expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
          credential_type: "api_key",
          header_name: "X-Api-Key",
          backend: "static",
        }),
      })
    } else if (method === "DELETE") {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ revoked: true }) })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ leases: [], total: 0 }),
      })
    }
  })
  // More specific mcp-servers route must come before the generic mcp** wildcard.
  await page.route("**/api/v1/mcp-servers**", (route) => {
    const method = route.request().method()
    if (method === "POST") {
      route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({ server_id: "srv-mock", name: "Mock Server", url: "https://mock.example.com", status: "active" }),
      })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ servers: [], total: 0 }),
      })
    }
  })
  await page.route("**/api/v1/mcp**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ sessions: [], tool_calls: [], total: 0, offset: 0, limit: 50 }),
    })
  })
  // WS-MC-FE-03 — devices list + project-scoped enrol token. The devices
  // endpoint supports optional `workspace_id` + `project_id` query params
  // (WS-MC-11). The route handler honours both filtered and unfiltered
  // GETs and returns an empty list by default; specs that need a populated
  // table register their own handler AFTER mockApi().
  await page.route("**/api/v1/devices**", (route) => {
    const method = route.request().method()
    if (method !== "GET") {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({}),
      })
      return
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ devices: [], total: 0 }),
    })
  })
  // WS-MC-10 launcher enrol-token. Always returns a deterministic plaintext
  // key so the sheet's "shown once" copy block renders in smoke runs.
  await page.route("**/api/v1/launcher/enrol-token**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        id: "tok_mock_enrol",
        plaintext_key: "lupid_enrol_mock_key_aaaaaaaaaaaaaaaaaaaaaaaa",
        expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      }),
    })
  })
  await page.route("**/api/v1/tenants**", (route) => {
    const method = route.request().method()
    if (method === "POST") {
      route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          tenant_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
          name: "New Tenant",
          tier: "free",
          created_at: new Date().toISOString(),
        }),
      })
    } else if (method === "PATCH") {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ tenant_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", updated: true, updated_at: new Date().toISOString() }),
      })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          tenants: [
            { tenant_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "Acme Corp", tier: "pro", created_at: "2024-01-01T00:00:00Z", updated_at: "2024-01-01T00:00:00Z" },
            { tenant_id: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", name: "Startup Inc", tier: "starter", created_at: "2024-02-01T00:00:00Z", updated_at: "2024-02-01T00:00:00Z" },
          ],
          total: 2,
        }),
      })
    }
  })

  // MERGE-F12 — stub /me/effective-actions so <ActionGate fallback="hide">
  // renders tabs in tests. Default returns the full action vocabulary
  // (test-as-admin); per-test overrides registered AFTER mockApi() take
  // precedence and can narrow this to assert RBAC denials. The kind-aware
  // tab filter in project-tab-strip.tsx (lines 190-196) runs BEFORE the
  // ActionGate, so endpoint-only / agent-only tabs remain correctly hidden
  // based on project kind even when all actions are granted.
  await page.route("**/api/v1/me/effective-actions**", (route) => {
    const url = new URL(route.request().url())
    const scopeKind = url.searchParams.get("scope_kind") ?? "tenant"
    const body: MeEffectiveActionsResponse = {
      tenant_id: "00000000-0000-0000-0000-000000000001",
      actions: [...ALL_ACTIONS],
      role:
        scopeKind === "tenant"
          ? "TenantSuperAdmin"
          : scopeKind === "workspace"
            ? "WorkspaceOwner"
            : "ProjectAdmin",
      expires_at: null,
      computed_at: new Date().toISOString(),
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(body),
    })
  })
}

/** Mock auth /api/auth/* so tests don't need a live auth server */

/**
 * Mock both NextAuth session endpoint and legacy /api/auth/me.
 * NextAuth's useSession() fetches /api/auth/session — this must be mocked
 * for PermissionGate / useAuth() to see the intended role.
 */
async function mockAuthAs(
  page: Page,
  role: "superadmin" | "admin" | "operator" | "viewer",
  userId: string,
  email: string,
  fullName: string,
) {
  const expires = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString()

  // NextAuth v5 session endpoint — useSession() reads this
  await page.route("**/api/auth/session**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        user: { name: fullName, email, id: userId, role, tenant_id: "00000000-0000-0000-0000-000000000001" },
        expires,
      }),
    })
  })

  // Legacy /api/auth/me endpoint — fallback path in useAuth()
  await page.route("**/api/auth/me**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ user: { user_id: userId, email, full_name: fullName, role } }),
    })
  })
}

export async function mockAuthAsSuperAdmin(page: Page) {
  await mockAuthAs(page, "superadmin", "usr_superadmin", "superadmin@agentum.local", "Platform SuperAdmin")
}

export async function mockAuthAsAdmin(page: Page) {
  await mockAuthAs(page, "admin", "usr_admin", "admin@agentum.local", "Default Admin")
}

export async function mockAuthAsOperator(page: Page) {
  await mockAuthAs(page, "operator", "usr_operator", "operator@agentum.local", "Test Operator")
}

export async function mockAuthAsViewer(page: Page) {
  await mockAuthAs(page, "viewer", "usr_viewer", "viewer@agentum.local", "Test Viewer")
}

export async function mockAuthUnauthorized(page: Page) {
  await page.route("**/api/auth/session**", (route) => {
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({}) })
  })
  await page.route("**/api/auth/me**", (route) => {
    route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ error: "Unauthorized" }) })
  })
}

// WS-24: project-scoped routes mount under
//   /workspaces/[ws]/projects/[p]/<module>
// The project layout server-fetches BOTH the workspace, the project, and
// the effective-addons payload before the module page mounts, so any
// project-scoped e2e spec must stub all three.
//
// `addons` defaults to "everything enabled" so module pages render in
// full. The tab-strip spec overrides this map to assert per-addon gating.
const STUB_WS = "ws_acme"
const STUB_PROJECT = "prj_chatbot"
const STUB_TENANT = "tnt_demo"
const NOW_ISO = "2026-05-20T00:00:00Z"

export interface ProjectStubOpts {
  /** Override the agent_id (defaults to a stub UUID). Pass `null` to
   *  exercise the "Agent not onboarded" EmptyState. */
  agentId?: string | null
  /** Per-add-on enabled flags. Defaults to every documented add-on enabled. */
  addons?: Record<string, boolean>
  /**
   * WS-MC-FE-02 — governance mode for the stubbed project. Defaults to
   * "agent" (the v1 default that pre-WS-MC tests assume). Pass `"endpoint"`
   * to assert the kind-aware sidebar + EndpointProjectHome render.
   */
  kind?: "agent" | "endpoint"
}

const DEFAULT_ADDONS: Record<string, boolean> = {
  "addon.audit.core":            true,
  "addon.detection.alerts":      true,
  "addon.enforcement.mcp-gateway": true,
  "addon.policy.hitl":           true,
  "addon.identity.byok":         true,
}

export async function mockProjectShell(page: Page, opts: ProjectStubOpts = {}) {
  const agentId =
    opts.agentId === undefined
      ? "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
      : opts.agentId
  const addonsMap = { ...DEFAULT_ADDONS, ...(opts.addons ?? {}) }
  const kind = opts.kind ?? "agent"

  await page.route(`**/api/v1/workspaces/${STUB_WS}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: STUB_WS,
        name: "Acme",
        slug: "acme",
        description: "Customer-facing copilots",
        cascade_tenant_admins: true,
        project_count: 3,
        member_count: 7,
        my_role: "WorkspaceOwner",
        can_create: true,
        status: "healthy",
        created_by_email: "demo@lupid.local",
        tenant_id: STUB_TENANT,
        template_id: null,
        created_at: NOW_ISO,
        updated_at: NOW_ISO,
        deleted_at: null,
        delete_purge_after: null,
      }),
    })
  })

  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          project_id: STUB_PROJECT,
          workspace_id: STUB_WS,
          tenant_id: STUB_TENANT,
          name: "Support Chatbot",
          slug: "chatbot",
          archetype: "internal_copilot",
          agent_id: agentId,
          kind,
          kind_locked_at: null,
          created_at: NOW_ISO,
          updated_at: NOW_ISO,
          deleted_at: null,
          delete_purge_after: null,
        }),
      })
    },
  )

  // S1-FE-CUSTOMERS-TAB / task #87 — the dashboard layout + tab strip
  // poll several project-scoped endpoints (alerts badge, sessions
  // count, HITL queue, agent detail). When unmocked they 403 against
  // a docker backend that doesn't know these stub IDs, and
  // `<AccessDeniedBoundary>` swallows the page into an "Access denied"
  // panel. Stub them all with empty/200 shapes so the page renders.
  //
  // These overrides MUST register before any earlier flat `/alerts`,
  // `/sessions`, `/hitl` mocks would match — and since `mockProjectShell`
  // is called AFTER `mockApi`, this is guaranteed by Playwright's
  // reverse-registration matching.
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/alerts**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ alerts: [], total: 0 }),
      })
    },
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/sessions**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ sessions: [], total: 0 }),
      })
    },
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/hitl/**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ requests: [], total: 0, pending_count: 0 }),
      })
    },
  )
  // Agent detail — exact match (no trailing wildcard) so sub-paths
  // like `/interception-health` route to their own dedicated mocks
  // instead of getting this agent JSON (which would crash
  // `InterceptionHealthPanel` on the missing `STATUS_CFG[data.status]`
  // key).
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/agents/${agentId}`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          agent_id: agentId,
          tenant_id: STUB_TENANT,
          workspace_id: STUB_WS,
          project_id: STUB_PROJECT,
          name: "Alice Agent",
          status: "active",
          owner_email: "alice@example.com",
          purpose: "Test",
          framework: "langchain",
          declared_tools: [],
          data_classes: [],
          trust_level: "medium",
          version: 1,
          created_at: NOW_ISO,
          updated_at: NOW_ISO,
          last_active: null,
          capabilities: {},
          auth_mode: "Authenticated",
        }),
      })
    },
  )
  // Specific sub-path: `/interception-health` returns a valid
  // `STATUS_CFG`-keyed status so the Overview tab's
  // `<InterceptionHealthPanel>` doesn't crash on
  // `STATUS_CFG[data.status].Icon`. Registered AFTER the broad mock
  // so this specific match takes priority.
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/agents/${agentId}/interception-health`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          status: "intercepted",
          diagnostics: [],
          last_event_at: NOW_ISO,
        }),
      })
    },
  )
  // Project list inside the workspace (sidebar workspace switcher /
  // projects-in-workspace dropdown).
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          projects: [
            {
              project_id: STUB_PROJECT,
              workspace_id: STUB_WS,
              tenant_id: STUB_TENANT,
              name: "Support Chatbot",
              slug: "chatbot",
              archetype: "internal_copilot",
              agent_id: agentId,
              kind,
              kind_locked_at: null,
              created_at: NOW_ISO,
              updated_at: NOW_ISO,
              deleted_at: null,
            },
          ],
          total: 1,
        }),
      })
    },
  )

  await page.route(`**/api/v1/addons/effective/${STUB_PROJECT}`, (route) => {
    const addons: Record<string, { enabled: boolean; source: string; config: Record<string, unknown> }> = {}
    for (const [k, v] of Object.entries(addonsMap)) {
      addons[k] = { enabled: v, source: "tenant", config: {} }
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        project_id: STUB_PROJECT,
        workspace_id: STUB_WS,
        tenant_id: STUB_TENANT,
        addons,
      }),
    })
  })
}

/** Build a project-scoped URL for a module. Useful for keeping the
 *  workspace/project ID centralized so updates land in one place. */
export function projectUrl(modulePath: string): string {
  const path = modulePath.startsWith("/") ? modulePath : `/${modulePath}`
  return `/workspaces/${STUB_WS}/projects/${STUB_PROJECT}${path === "/" ? "" : path}`
}
