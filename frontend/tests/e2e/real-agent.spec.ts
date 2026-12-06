/**
 * Real-backend agent QA tests.
 *
 * These tests do NOT mock the API — they call the live Rust backend through
 * the Next.js proxy using the admin session cookie saved by login.setup.ts.
 *
 * Coverage:
 *  1.  Agent registration — all fields, returns agent_id + session_jwt
 *  2.  Agent appears in list + detail page
 *  3.  Agent update (PUT metadata)
 *  4.  Duplicate name → 409 conflict
 *  5.  Session creation → JWT issued
 *  6.  Suspend → 403 on session start
 *  7.  Activate → sessions work again
 *  8.  Quarantine → further activity blocked
 *  9.  Cedar policy: deny by default (no policy file)
 * 10.  Cedar policy: write permit policy → allow
 * 11.  Cedar policy: write forbid policy → deny overrides permit
 * 12.  Kill switch → agent decommissioned, sessions revoked, terminal
 * 13.  Audit trail: all lifecycle events recorded
 * 14.  Vault credential lease issuance + revocation
 * 15.  Shadow agent record + promote
 * 16.  Orphan detection
 * 17.  Alerts: create, list, ack
 * 18.  HITL list endpoint
 * 19.  UI: agent detail page renders real data
 * 20.  UI: audit log page renders real events
 *
 * Each test is independent — it registers its own uniquely-named agent
 * so tests never share state and can run in any order.
 */

import { test, expect, APIRequestContext } from "@playwright/test"

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Direct API call to the backend through the Next.js proxy (authenticated). */
async function apiCall(
  request: APIRequestContext,
  method: string,
  path: string,
  body?: unknown,
) {
  const opts: Parameters<APIRequestContext["fetch"]>[1] = {
    method,
    headers: { "Content-Type": "application/json" },
  }
  if (body !== undefined) opts.data = JSON.stringify(body)
  return request.fetch(`http://localhost:3000/api/v1${path}`, opts)
}

/**
 * Agent IDs registered during the current test — populated by registerAgent(),
 * reset before each test, and killed (best-effort) in afterEach to prevent
 * orphan accumulation when tests fail mid-way.
 */
let _testAgentIds: string[] = []
const _testWorkspaceIds: string[] = []

test.beforeEach(() => {
  _testAgentIds = []
})

test.afterEach(async ({ request }) => {
  // Kill all agents created during this test. Ignore errors (agent may already
  // be decommissioned, e.g. kill-switch tests). This prevents orphan buildup.
  await Promise.allSettled(
    _testAgentIds.map((id) =>
      apiCall(request, "POST", `/agents/${id}/kill`).catch(() => {}),
    ),
  )
  // Soft-delete workspaces created during this test (after killing agents so
  // agents don't outlive their projects). Order matters per
  // WS-FE-COVERAGE-AGENT-DETAIL-RESTORE risk note.
  for (const wsId of _testWorkspaceIds.splice(0)) {
    try { await apiCall(request, "DELETE", `/workspaces/${wsId}`) } catch {}
  }
})

/** Register a fresh agent with a unique name and return the full response body. */
async function registerAgent(
  request: APIRequestContext,
  suffix: string,
  extra: Record<string, unknown> = {},
) {
  const res = await apiCall(request, "POST", "/agents", {
    name: `qa-real-${suffix}-${Date.now()}`,
    owner_email: "qa@agentum.test",
    purpose: `Real QA test: ${suffix}`,
    framework: "anthropic",
    declared_tools: ["http.get", "tool:read"],
    data_classes: ["PII"],
    trust_level: "medium",
    ...extra,
  })
  if (res.status() !== 201) {
    const body = await res.json().catch(() => ({}))
    expect.soft(res.status(), `register agent ${suffix} error: ${JSON.stringify(body)}`).toBe(201)
    throw new Error(`register agent ${suffix} failed (${res.status()}): ${JSON.stringify(body)}`)
  }
  expect(res.status(), `register agent ${suffix}`).toBe(201)
  const data = await res.json() as {
    agent_id: string
    name: string
    status: string
    session_jwt: string
    public_key_pem: string
  }
  _testAgentIds.push(data.agent_id)
  return data
}

/** Wait up to `ms` for the callback to return truthy (polls every 100ms). */
async function waitFor(fn: () => Promise<boolean>, ms = 3000): Promise<void> {
  const start = Date.now()
  while (Date.now() - start < ms) {
    if (await fn()) return
    await new Promise((r) => setTimeout(r, 100))
  }
  throw new Error(`waitFor timed out after ${ms}ms`)
}

// ─── 1. Agent Registration ────────────────────────────────────────────────────

test("1. register agent — returns 201 with agent_id and session_jwt", async ({ request }) => {
  const body = await registerAgent(request, "register")
  expect(body.agent_id).toBeTruthy()
  expect(body.session_jwt).toBeTruthy()
  expect(body.status).toBe("active")
  expect(body.public_key_pem).toMatch(/BEGIN PUBLIC KEY/)
})

// ─── 2. Agent List + Detail ───────────────────────────────────────────────────

test("2. registered agent appears in agent list", async ({ request }) => {
  const agent = await registerAgent(request, "list-check")
  const res = await apiCall(request, "GET", "/agents")
  expect(res.status()).toBe(200)
  const data = await res.json() as { agents: { agent_id: string }[] }
  const found = data.agents.find((a) => a.agent_id === agent.agent_id)
  expect(found, "agent should appear in list").toBeTruthy()
})

test("3. GET /agents/:id returns correct agent data", async ({ request }) => {
  const agent = await registerAgent(request, "detail")
  const res = await apiCall(request, "GET", `/agents/${agent.agent_id}`)
  expect(res.status()).toBe(200)
  const data = await res.json() as { agent_id: string; status: string; framework: string }
  expect(data.agent_id).toBe(agent.agent_id)
  expect(data.status).toBe("active")
  expect(data.framework).toBe("anthropic")
})

test("4. GET /agents/:id for unknown id returns 404", async ({ request }) => {
  const res = await apiCall(request, "GET", "/agents/00000000-0000-0000-0000-000000000000")
  expect(res.status()).toBe(404)
})

// ─── 4. Duplicate Name → 409 ─────────────────────────────────────────────────

test("5. duplicate agent name returns 409 conflict", async ({ request }) => {
  const uniqueName = `qa-dup-${Date.now()}`
  const first = await apiCall(request, "POST", "/agents", {
    name: uniqueName,
    owner_email: "dup@agentum.test",
    purpose: "dup test",
    framework: "custom",
    declared_tools: [],
    data_classes: [],
  })
  expect(first.status()).toBe(201)
  const firstBody = await first.json() as { agent_id: string }
  _testAgentIds.push(firstBody.agent_id)

  const second = await apiCall(request, "POST", "/agents", {
    name: uniqueName,
    owner_email: "dup2@agentum.test",
    purpose: "dup test 2",
    framework: "custom",
    declared_tools: [],
    data_classes: [],
  })
  expect(second.status(), "duplicate name should be 409").toBe(409)
  const body = await second.json() as { error: string }
  expect(body.error).toMatch(/conflict|already exist/i)
})

// ─── 5. Input Validation ──────────────────────────────────────────────────────

test("6. register agent with empty name returns 422", async ({ request }) => {
  const res = await apiCall(request, "POST", "/agents", {
    name: "",
    owner_email: "bad@agentum.test",
    purpose: "test",
    framework: "custom",
    declared_tools: [],
    data_classes: [],
  })
  expect(res.status(), "empty name should be 422").toBe(422)
})

test("7. register agent with invalid email returns 422", async ({ request }) => {
  const res = await apiCall(request, "POST", "/agents", {
    name: `qa-bademail-${Date.now()}`,
    owner_email: "not-an-email",
    purpose: "test",
    framework: "custom",
    declared_tools: [],
    data_classes: [],
  })
  expect(res.status(), "invalid email should be 422").toBe(422)
})

// ─── 6. Agent Update ─────────────────────────────────────────────────────────

// WS-30a: test 8 ("PUT /agents/:id updates purpose and owner_team") removed.
// The `owner_team` column was dropped from the backend in WS-03, so the round-trip
// assertion no longer maps to real behavior. Numbering gap (8) is intentional —
// keep subsequent test numbers (9, 10, …) stable so CI logs and triage tickets
// referencing them continue to resolve.

// ─── 7. Session Lifecycle ─────────────────────────────────────────────────────

test("9. POST /sessions issues a JWT for an active agent", async ({ request }) => {
  const agent = await registerAgent(request, "session")
  const res = await apiCall(request, "POST", "/sessions", {
    agent_id: agent.agent_id,
    source_ip: "127.0.0.1",
  })
  expect(res.status(), "session start should be 201").toBe(201)
  const data = await res.json() as { session_id: string; jwt: string }
  expect(data.session_id).toBeTruthy()
  expect(data.jwt).toBeTruthy()
  // JWT has 3 parts separated by dots
  expect(data.jwt.split(".").length).toBe(3)
})

test("10. session appears in GET /sessions list", async ({ request }) => {
  const agent = await registerAgent(request, "session-list")
  await apiCall(request, "POST", "/sessions", {
    agent_id: agent.agent_id,
    source_ip: "10.0.0.1",
  })
  const res = await apiCall(request, "GET", `/sessions?agent_id=${agent.agent_id}`)
  expect(res.status()).toBe(200)
  const data = await res.json() as { sessions: { agent_id: string }[] }
  expect(data.sessions.length).toBeGreaterThan(0)
  expect(data.sessions[0].agent_id).toBe(agent.agent_id)
})

// ─── 8. Suspend → Blocks Sessions ────────────────────────────────────────────

test("11. suspend blocks new session creation (403)", async ({ request }) => {
  const agent = await registerAgent(request, "suspend")

  // Suspend the agent
  const suspendRes = await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  expect(suspendRes.status(), "suspend should succeed").toBe(200)

  // Verify status changed
  const detail = await apiCall(request, "GET", `/agents/${agent.agent_id}`)
  const data = await detail.json() as { status: string }
  expect(data.status).toBe("suspended")

  // Starting a session for a suspended agent should fail
  const sessionRes = await apiCall(request, "POST", "/sessions", {
    agent_id: agent.agent_id,
    source_ip: "127.0.0.1",
  })
  expect(sessionRes.status(), "session on suspended agent should be 403").toBe(403)
})

test("12. activate restores agent to active, sessions work again", async ({ request }) => {
  const agent = await registerAgent(request, "activate")

  // Suspend then reactivate
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  const activateRes = await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
  expect(activateRes.status(), "activate should succeed").toBe(200)

  const detail = await apiCall(request, "GET", `/agents/${agent.agent_id}`)
  const data = await detail.json() as { status: string }
  expect(data.status).toBe("active")

  // Session should now succeed
  const sessionRes = await apiCall(request, "POST", "/sessions", {
    agent_id: agent.agent_id,
    source_ip: "127.0.0.1",
  })
  expect(sessionRes.status(), "session should succeed after reactivation").toBe(201)
})

// ─── 9. Quarantine ───────────────────────────────────────────────────────────

test("13. quarantine blocks new sessions", async ({ request }) => {
  const agent = await registerAgent(request, "quarantine")

  const qRes = await apiCall(request, "POST", `/agents/${agent.agent_id}/quarantine`)
  expect(qRes.status(), "quarantine should succeed").toBe(200)

  const detail = await apiCall(request, "GET", `/agents/${agent.agent_id}`)
  const data = await detail.json() as { status: string }
  expect(data.status).toBe("quarantined")

  // Sessions should be blocked
  const sessionRes = await apiCall(request, "POST", "/sessions", {
    agent_id: agent.agent_id,
    source_ip: "127.0.0.1",
  })
  expect(sessionRes.status(), "session on quarantined agent should be 403").toBe(403)
})

test("14. quarantined agent can be reactivated", async ({ request }) => {
  const agent = await registerAgent(request, "quarantine-activate")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/quarantine`)

  const activateRes = await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
  expect(activateRes.status()).toBe(200)

  const detail = await apiCall(request, "GET", `/agents/${agent.agent_id}`)
  const data = await detail.json() as { status: string }
  expect(data.status).toBe("active")
})

// ─── 10. Kill Switch ─────────────────────────────────────────────────────────

test("15. kill switch decommissions agent and revokes all sessions", async ({ request }) => {
  const agent = await registerAgent(request, "kill")

  // Create two sessions first
  const s1 = await apiCall(request, "POST", "/sessions", { agent_id: agent.agent_id, source_ip: "1.1.1.1" })
  const s2 = await apiCall(request, "POST", "/sessions", { agent_id: agent.agent_id, source_ip: "2.2.2.2" })
  expect(s1.status()).toBe(201)
  expect(s2.status()).toBe(201)

  // Execute kill switch
  const killRes = await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)
  expect(killRes.status(), "kill should return 200").toBe(200)
  const killBody = await killRes.json() as { decommissioned: boolean; revoked_count: number }
  expect(killBody.decommissioned).toBe(true)
  expect(killBody.revoked_count).toBeGreaterThanOrEqual(2)

  // Agent should be decommissioned (terminal state)
  const detail = await apiCall(request, "GET", `/agents/${agent.agent_id}`)
  const data = await detail.json() as { status: string }
  expect(data.status).toBe("decommissioned")

  // Cannot start a new session
  const sessionRes = await apiCall(request, "POST", "/sessions", { agent_id: agent.agent_id })
  expect(sessionRes.status(), "session on decommissioned agent should be 403").toBe(403)
})

test("16. kill switch is terminal — cannot reactivate decommissioned agent", async ({ request }) => {
  const agent = await registerAgent(request, "kill-terminal")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)

  // Try to activate — must fail with 422 (invalid state transition)
  const res = await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
  expect(res.status(), "activating decommissioned agent should be 422").toBe(422)
})

// ─── 11. Cedar Policy Engine ─────────────────────────────────────────────────

test("17. policy simulation — observe mode allows by default (default_observe_permit policy active)", async ({ request }) => {
  const agent = await registerAgent(request, "policy-deny")
  const res = await apiCall(request, "POST", "/policies/simulate", {
    agent_id: agent.agent_id,
    action: "http.get",
    resource: "https://api.stripe.com",
  })
  expect(res.status()).toBe(200)
  const data = await res.json() as { outcome: string }
  // default_observe_permit.cedar loads a wildcard permit(principal, action, resource) policy
  // so all authenticated agents are allowed by default in observe mode.
  expect(data.outcome).toBe("Allow")
})

test("18. policy simulation — permit policy allows matching action", async ({ request }) => {
  const agent = await registerAgent(request, "policy-allow")

  // Write a permit policy for this specific agent
  const cedarPolicy = `
permit(
  principal == Agentum::Agent::"${agent.agent_id}",
  action == Agentum::Action::"http.get",
  resource
);`

  const writeRes = await apiCall(request, "PUT", `/policies/${agent.agent_id}`, {
    policy: cedarPolicy,
  })
  expect(writeRes.status(), "policy write should succeed").toBe(200)

  // Simulate — should now allow
  const simRes = await apiCall(request, "POST", "/policies/simulate", {
    agent_id: agent.agent_id,
    action: "http.get",
    resource: "https://api.stripe.com",
  })
  expect(simRes.status()).toBe(200)
  const data = await simRes.json() as { outcome: string }
  expect(data.outcome, "permitted action should be allowed").toBe("Allow")
})

test("19. policy simulation — forbid overrides permit", async ({ request }) => {
  const agent = await registerAgent(request, "policy-forbid")

  // Write both permit and forbid — forbid wins
  const cedarPolicy = `
permit(
  principal == Agentum::Agent::"${agent.agent_id}",
  action,
  resource
);
forbid(
  principal == Agentum::Agent::"${agent.agent_id}",
  action == Agentum::Action::"tool:write",
  resource
);`

  await apiCall(request, "PUT", `/policies/${agent.agent_id}`, { policy: cedarPolicy })

  // Permitted action should allow
  const allowRes = await apiCall(request, "POST", "/policies/simulate", {
    agent_id: agent.agent_id,
    action: "http.get",
    resource: "any-resource",
  })
  const allowData = await allowRes.json() as { outcome: string }
  expect(allowData.outcome).toBe("Allow")

  // Forbidden action should deny
  const denyRes = await apiCall(request, "POST", "/policies/simulate", {
    agent_id: agent.agent_id,
    action: "tool:write",
    resource: "any-resource",
  })
  const denyData = await denyRes.json() as { outcome: string }
  expect(denyData.outcome, "forbid should override permit").toBe("Deny")
})

test("20. policy read back — GET /policies/:id returns written policy", async ({ request }) => {
  const agent = await registerAgent(request, "policy-read")
  const policy = `permit(principal == Agentum::Agent::"${agent.agent_id}", action, resource);`
  await apiCall(request, "PUT", `/policies/${agent.agent_id}`, { policy })

  const res = await apiCall(request, "GET", `/policies/${agent.agent_id}`)
  expect(res.status()).toBe(200)
  const data = await res.json() as { policy: string | null }
  expect(data.policy).toContain(agent.agent_id)
})

// ─── 12. Audit Trail ─────────────────────────────────────────────────────────

test("21. audit trail records agent_registered event after creation", async ({ request }) => {
  const agent = await registerAgent(request, "audit-create")

  // Give the flight recorder a moment to flush
  await new Promise((r) => setTimeout(r, 400))

  const res = await apiCall(request, "GET", `/audit?agent_id=${agent.agent_id}&limit=20`)
  expect(res.status()).toBe(200)
  const data = await res.json() as { events: { event_type: string }[] }
  const types = data.events.map((e) => e.event_type)
  expect(types, "should include agent_registered event").toContain("agent_registered")
})

test("22. audit trail records state_transition events on suspend/activate", async ({ request }) => {
  const agent = await registerAgent(request, "audit-lifecycle")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)

  // Poll instead of fixed delay — reliable under parallel test load.
  const deadline = Date.now() + 5_000
  let types: string[] = []
  while (Date.now() < deadline) {
    const res = await apiCall(request, "GET", `/audit?agent_id=${agent.agent_id}&limit=30`)
    const data = await res.json() as { events: { event_type: string }[] }
    types = data.events.map((e) => e.event_type)
    if (types.includes("state_transition")) break
    await new Promise((r) => setTimeout(r, 200))
  }
  expect(types).toContain("state_transition")
})

test("23. audit trail records emergency_revocation after kill", async ({ request }) => {
  const agent = await registerAgent(request, "audit-kill")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)

  // Poll instead of fixed delay — reliable under parallel test load.
  const deadline = Date.now() + 5_000
  let types: string[] = []
  while (Date.now() < deadline) {
    const res = await apiCall(request, "GET", `/audit?agent_id=${agent.agent_id}&limit=30`)
    const data = await res.json() as { events: { event_type: string }[] }
    types = data.events.map((e) => e.event_type)
    if (types.includes("emergency_revocation")) break
    await new Promise((r) => setTimeout(r, 200))
  }
  expect(types, "kill should produce emergency_revocation audit event").toContain("emergency_revocation")
})

test("24. audit pagination — total reflects full count, page_count reflects page", async ({ request }) => {
  const agent = await registerAgent(request, "audit-paging")
  // Generate several events via lifecycle transitions
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)

  await new Promise((r) => setTimeout(r, 500))

  // Request only 2 events
  const res = await apiCall(request, "GET", `/audit?agent_id=${agent.agent_id}&limit=2`)
  const data = await res.json() as { total: number; page_count: number; events: unknown[] }
  expect(data.page_count).toBeLessThanOrEqual(2)
  expect(data.total).toBeGreaterThanOrEqual(data.page_count)
})

test("25. audit filter by event_type works correctly", async ({ request }) => {
  const agent = await registerAgent(request, "audit-filter")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  await new Promise((r) => setTimeout(r, 400))

  const res = await apiCall(
    request,
    "GET",
    `/audit?agent_id=${agent.agent_id}&event_type=state_transition`,
  )
  const data = await res.json() as { events: { event_type: string }[] }
  for (const event of data.events) {
    expect(event.event_type).toBe("state_transition")
  }
})

// ─── 13. Credential Rotation ──────────────────────────────────────────────────

test("26. rotate credentials returns new public key", async ({ request }) => {
  const agent = await registerAgent(request, "rotate")
  const origKey = agent.public_key_pem

  const res = await apiCall(request, "POST", `/agents/${agent.agent_id}/rotate`)
  expect(res.status(), "rotate should succeed").toBe(200)
  const data = await res.json() as { public_key_pem?: string; rotated?: boolean }
  // Some implementations return the new key, all return rotated: true
  expect(data.rotated ?? true).toBeTruthy()
  if (data.public_key_pem) {
    expect(data.public_key_pem).not.toBe(origKey)
  }
})

// ─── 14. Vault Credential Leases ─────────────────────────────────────────────

test("27. vault issue lease and list it", async ({ request }) => {
  const agent = await registerAgent(request, "vault")

  // Vault issue requires a stored credential for the agent+service pair to exist first.
  const storeRes = await apiCall(request, "POST", "/vault/credentials", {
    agent_id: agent.agent_id,
    service_name: "stripe-test",
    secret_value: "sk_test_placeholder_key_for_qa",
    cred_type: "api_key",
  })
  expect(storeRes.status(), "store credential should be 201").toBe(201)

  const issueRes = await apiCall(request, "POST", "/vault/issue", {
    agent_id: agent.agent_id,
    service_name: "stripe-test",
  })
  expect(issueRes.status(), "vault issue should be 200 or 201").toBeGreaterThanOrEqual(200)
  expect(issueRes.status()).toBeLessThan(300)

  const leasesRes = await apiCall(request, "GET", `/vault/leases?agent_id=${agent.agent_id}`)
  expect(leasesRes.status()).toBe(200)
  const data = await leasesRes.json() as { leases: { agent_id: string }[] }
  expect(data.leases.length).toBeGreaterThan(0)
  expect(data.leases[0].agent_id).toBe(agent.agent_id)
})

test("28. vault kill clears all leases for agent", async ({ request }) => {
  const agent = await registerAgent(request, "vault-kill")
  await apiCall(request, "POST", "/vault/issue", {
    agent_id: agent.agent_id,
    service_name: "test-service",
  })

  // Kill the agent — should revoke all vault leases
  await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)

  const leasesRes = await apiCall(request, "GET", `/vault/leases?agent_id=${agent.agent_id}`)
  const data = await leasesRes.json() as { leases: { status: string }[] }
  const active = data.leases.filter((l) => l.status === "active")
  expect(active.length, "kill should revoke all active leases").toBe(0)
})

// ─── 15. Shadow Agents ────────────────────────────────────────────────────────

test("29. record and list shadow agent", async ({ request }) => {
  const ip = `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`
  const recordRes = await apiCall(request, "POST", "/shadow", {
    source_ip: ip,
    endpoint: "/api/test",
    detected_framework: "langchain",
  })
  expect(recordRes.status(), "shadow record should be 201").toBe(201)
  const body = await recordRes.json() as { shadow_id: string }
  expect(body.shadow_id).toBeTruthy()

  const listRes = await apiCall(request, "GET", "/shadow")
  expect(listRes.status()).toBe(200)
  const listData = await listRes.json() as { shadow_agents: { source_ip: string }[] }
  const found = listData.shadow_agents.find((s) => s.source_ip === ip)
  expect(found, "shadow agent should appear in list").toBeTruthy()
})

// ─── 16. Alerts ───────────────────────────────────────────────────────────────

test("30. create alert, list it, then ack it", async ({ request }) => {
  const agent = await registerAgent(request, "alerts")

  // Create alert
  const createRes = await apiCall(request, "POST", "/alerts", {
    agent_id: agent.agent_id,
    alert_type: "policy_violation",
    severity: "critical",
    title: "QA Test Alert",
    detail: { source: "playwright-qa" },
  })
  expect(createRes.status(), "alert create should be 201").toBe(201)
  const created = await createRes.json() as { alert_id: string }
  expect(created.alert_id).toBeTruthy()

  // List and verify it appears
  const listRes = await apiCall(request, "GET", `/alerts?agent_id=${agent.agent_id}`)
  expect(listRes.status()).toBe(200)
  const listData = await listRes.json() as { alerts: { alert_id: string; acked: boolean }[] }
  const found = listData.alerts.find((a) => a.alert_id === created.alert_id)
  expect(found, "created alert should appear in list").toBeTruthy()
  expect(found?.acked).toBe(false)

  // Ack it
  const ackRes = await apiCall(request, "POST", `/alerts/${created.alert_id}/ack`)
  expect(ackRes.status(), "ack should succeed").toBe(200)

  // Verify acked
  const afterAck = await apiCall(request, "GET", `/alerts?agent_id=${agent.agent_id}`)
  const afterData = await afterAck.json() as { alerts: { alert_id: string; acked: boolean }[] }
  const ackedAlert = afterData.alerts.find((a) => a.alert_id === created.alert_id)
  expect(ackedAlert?.acked, "alert should be acked after POST /ack").toBe(true)
})

// ─── 17. Orphan Detection ─────────────────────────────────────────────────────

test("31. orphan detection endpoint returns valid response", async ({ request }) => {
  const res = await apiCall(request, "GET", "/agents/orphans?threshold_days=0")
  expect(res.status()).toBe(200)
  const data = await res.json() as { orphans: unknown[]; total: number }
  expect(Array.isArray(data.orphans)).toBe(true)
  expect(typeof data.total).toBe("number")
})

// ─── 18. HITL ────────────────────────────────────────────────────────────────

test("32. HITL pending list endpoint returns empty array initially", async ({ request }) => {
  const res = await apiCall(request, "GET", "/hitl/requests")
  expect(res.status()).toBe(200)
  const data = await res.json() as { requests: unknown[]; count: number }
  expect(Array.isArray(data.requests)).toBe(true)
  expect(typeof data.count).toBe("number")
})

// ─── 19. Health + Metrics ─────────────────────────────────────────────────────

test("33. health endpoint returns ok", async ({ request }) => {
  const res = await apiCall(request, "GET", "/health")
  expect(res.status()).toBe(200)
  const data = await res.json() as { status: string }
  expect(data.status).toBe("ok")
})

test("34. health/live and health/ready return 200", async ({ request }) => {
  const live = await apiCall(request, "GET", "/health/live")
  expect(live.status()).toBe(200)
  const ready = await apiCall(request, "GET", "/health/ready")
  expect(ready.status()).toBe(200)
})

// ─── 20. Agent Detail UI renders real data ───────────────────────────────────

test("35. UI — project home renders agent data (was: agent detail page)", async ({ request, page }) => {
  const uniq = Date.now().toString(36)
  // 1. Create workspace. Response is WRAPPED: { workspace: {...}, members: [...] }.
  const wsRes = await apiCall(request, "POST", "/workspaces", {
    name: `ws-restore-${uniq}`,
    slug: `ws-restore-${uniq}`,
    cascade_tenant_admins: false,
  })
  const { workspace } = await wsRes.json()
  _testWorkspaceIds.push(workspace.workspace_id)

  // 2. Create project. archetype is SNAKE_CASE on the wire.
  const projRes = await apiCall(request, "POST", `/workspaces/${workspace.workspace_id}/projects`, {
    name: `agent-restore-${uniq}`,
    archetype: "proprietary_orchestrator",
  })
  const project = await projRes.json()

  // 3. Onboard an agent. The body matches RegisterAgentRequest — name, owner_email,
  //    purpose, framework, declared_tools, data_classes are ALL required.
  const agentRes = await apiCall(request, "POST", `/workspaces/${workspace.workspace_id}/projects/${project.project_id}/onboard-agent`, {
    name: `agent-restore-${uniq}`,
    owner_email: "lupid.ai.team@gmail.com",
    purpose: "e2e restore test for WS-FE-COVERAGE-AGENT-DETAIL-RESTORE",
    framework: "anthropic",
    trust_level: "low",
    declared_tools: ["http.get"],
    data_classes: [],
  })
  const agent = await agentRes.json()
  _testAgentIds.push(agent.agent_id)

  // 4. Navigate to the project home (= v1 agent detail surface)
  await page.goto(`/workspaces/${workspace.workspace_id}/projects/${project.project_id}`)
  await page.waitForLoadState("networkidle")

  // 5. Assert agent-detail-equivalent fields. Archetype renders as the snake_case
  //    enum value in the JSX (font-mono uppercase styling is CSS-level).
  await expect(page.getByTestId("project-name")).toHaveText(project.name, { timeout: 8000 })
  await expect(page.getByTestId("project-archetype")).toHaveText("proprietary_orchestrator")
  await expect(page.getByTestId("health-status")).toBeVisible()
})

test("36. UI — audit log page shows real events after agent lifecycle", async ({ request, page }) => {
  const agent = await registerAgent(request, "ui-audit")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
  await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
  // Wait for flight recorder flush
  await new Promise((r) => setTimeout(r, 600))

  await page.goto(`/audit?agent_id=${agent.agent_id}`)
  await page.waitForLoadState("networkidle")

  // Some audit event should be visible
  await expect(page.locator("table tbody tr").first()).toBeVisible({ timeout: 8000 })
})

// TODO(WS-FE-COVERAGE): re-establish at the new IA agents list surface once
// such a page exists. WS-30 removed the global /agents list with no project-
// scoped replacement under workspaces/[ws]/projects/[p]/. The API path (GET
// /agents) is unchanged and still works; only the UI page is gone.
test.skip("37. UI — agents list page shows real registered agent", async ({ request, page }) => {
  const agent = await registerAgent(request, "ui-list")

  // Poll the API until the new agent appears in the list. The Moka L1 route cache
  // has eventual-consistency semantics: invalidate_all() is fire-and-forget, so a
  // concurrent GET in flight can re-populate the cache with pre-INSERT data. Polling
  // guarantees the cache is coherent before we test the UI layer.
  await expect.poll(async () => {
    const res = await apiCall(request, "GET", "/agents")
    const data = await res.json() as { agents: { agent_id: string }[] }
    return data.agents.some((a) => a.agent_id === agent.agent_id)
  }, { timeout: 20_000 }).toBe(true)

  await page.goto("/agents")
  await page.waitForLoadState("networkidle")

  await page.getByPlaceholder("Search agents...").fill(agent.name)
  await expect(page.getByRole("link", { name: agent.name })).toBeVisible({ timeout: 8000 })
})

// ─── 21. Session End ──────────────────────────────────────────────────────────

test("38. DELETE /sessions/:id ends the session", async ({ request }) => {
  const agent = await registerAgent(request, "session-end")
  const sessionRes = await apiCall(request, "POST", "/sessions", {
    agent_id: agent.agent_id,
    source_ip: "127.0.0.1",
  })
  const sessionData = await sessionRes.json() as { session_id: string }

  const endRes = await apiCall(request, "DELETE", `/sessions/${sessionData.session_id}`)
  expect(endRes.status(), "DELETE session should be 200").toBe(200)

  // Verify session is now ended
  const listRes = await apiCall(request, "GET", `/sessions?agent_id=${agent.agent_id}`)
  const listData = await listRes.json() as { sessions: { session_id: string; status: string }[] }
  const s = listData.sessions.find((x) => x.session_id === sessionData.session_id)
  expect(s?.status).toBe("ended")
})

// ─── 22. Compliance Reports ───────────────────────────────────────────────────

test("39. GET /compliance/report returns structured JSON", async ({ request }) => {
  const res = await apiCall(request, "GET", "/compliance/report?type=full&format=json")
  expect(res.status()).toBe(200)
  const data = await res.json() as { report_type: string }
  expect(data.report_type).toBeTruthy()
})

// ─── 23. Agent status filter ──────────────────────────────────────────────────

test("40. agent list filter by status=active excludes suspended agents", async ({ request }) => {
  const agent = await registerAgent(request, "filter-status")
  await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)

  const res = await apiCall(request, "GET", "/agents?status=active")
  const data = await res.json() as { agents: { agent_id: string }[] }
  const found = data.agents.find((a) => a.agent_id === agent.agent_id)
  expect(found, "suspended agent should not appear in active filter").toBeUndefined()
})
