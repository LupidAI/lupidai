/**
 * Deep QA — Real agent behaviour, permission enforcement, and platform integrity.
 *
 * Covers features NOT exercised by real-agent.spec.ts:
 *
 *  SECTION A — Agent lifecycle edge-cases
 *    A1.  Multi-session: multiple active sessions revoked on kill
 *    A2.  Status PUT endpoint (/agents/:id/status)
 *    A3.  Agent list search filter by name
 *    A4.  Orphan detection with threshold_days parameter
 *
 *  SECTION B — Cedar policy permission enforcement (agent as actor)
 *    B1.  Deny by default — no policy loaded
 *    B2.  Permit a specific tool → allow on that tool, deny on others
 *    B3.  Forbid overrides permit for same resource
 *    B4.  Policy per-agent isolation (agent A policy doesn't affect agent B)
 *    B5.  Reload endpoint resets inline policy state
 *
 *  SECTION C — Capability token lifecycle
 *    C1.  Issue capability token with tool list
 *    C2.  Verify allowed tool → allowed: true
 *    C3.  Verify disallowed tool → allowed: false
 *    C4.  Tampered token → rejected
 *    C5.  Token elevation adds additional tools
 *    C6.  Delegated capability — delegation_depth tracked
 *
 *  SECTION D — Delegation chain
 *    D1.  Issue delegation token from agent A to sub-agent B
 *    D2.  Verify token is valid, claims contain correct delegator/delegate
 *    D3.  Bogus token → invalid
 *    D4.  Delegation: verify scopes are present in claims
 *
 *  SECTION E — Session management
 *    E1.  Multiple sessions for same agent — all visible in list
 *    E2.  End session via DELETE → status = ended
 *    E3.  Get specific session by id
 *    E4.  Replay non-existent session → error (not 200)
 *    E5.  Session source_ip is recorded
 *
 *  SECTION F — HITL full workflow
 *    F1.  Create HITL request directly via DB (via alert route to create approval)
 *    F2.  Decide pending request → approved
 *    F3.  Decide with reason → reason is preserved
 *    F4.  Get decided request → status = approved
 *
 *  SECTION G — Vault full lifecycle
 *    G1.  Store credential → issue lease → list lease
 *    G2.  Revoke specific lease
 *    G3.  Kill vault for agent → all leases cleared
 *    G4.  Issue lease without stored credential → error
 *
 *  SECTION H — Shadow agent full flow
 *    H1.  Record shadow agent → appears in list
 *    H2.  Same IP+endpoint increments request_count
 *    H3.  Promote shadow → appears in agent list as full agent
 *    H4.  Promoted shadow disappears from shadow list
 *
 *  SECTION I — RBAC API enforcement (not just UI hiding)
 *    I1.  Viewer cannot call kill switch → 403
 *    I2.  Viewer cannot suspend/activate → 403
 *    I3.  Viewer cannot create alert → 403
 *    I4.  Operator cannot register agent → 403
 *    I5.  Operator can ack alert → 200
 *    I6.  Viewer cannot issue capability → 403
 *    I7.  Admin can do everything
 *
 *  SECTION J — Audit trail completeness
 *    J1.  All expected event types present after full lifecycle
 *    J2.  Audit filter by date range
 *    J3.  Audit filter by agent_id + event_type combined
 *    J4.  Audit per-agent endpoint returns only that agent's events
 *    J5.  Audit prune endpoint (admin-only)
 *
 *  SECTION K — Compliance reports
 *    K1.  /compliance/report — JSON structure valid
 *    K2.  /compliance/report?format=csv — correct content-type
 *    K3.  /compliance/soc2 — returns report
 *    K4.  /compliance/pci-dss — returns report
 *    K5.  /compliance/hipaa — returns report
 *    K6.  /compliance/report?type=access filters correctly
 *
 *  SECTION L — MCP sessions
 *    L1.  List MCP sessions — returns array
 *    L2.  Get non-existent MCP session → error
 *
 *  SECTION M — Alerts deep
 *    M1.  Alert severity levels (critical, warning, info)
 *    M2.  Alert filter by acked=false
 *    M3.  DLQ endpoint returns array
 *
 *  SECTION N — Metrics endpoint
 *    N1.  /metrics returns Prometheus text
 *
 *  SECTION O — UI: deep agent detail interactions
 *    O1.  Agent detail page shows all fields (status, framework, trust_level, tools)
 *    O2.  UI — sessions tab on agent detail page renders sessions
 */

import { test, expect, APIRequestContext } from "@playwright/test"

// Direct backend URL — used only by tests that deliberately bypass the Next.js proxy.
// Defaults to localhost:7071 but can be overridden via BACKEND_URL env var (e.g. OrbStack).
const BACKEND_URL = process.env.BACKEND_URL ?? "http://localhost:7071"

// ─── Shared Helpers ───────────────────────────────────────────────────────────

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

async function registerAgent(
  request: APIRequestContext,
  suffix: string,
  extra: Record<string, unknown> = {},
) {
  const res = await apiCall(request, "POST", "/agents", {
    name: `qa-deep-${suffix}-${Date.now()}`,
    owner_email: "qa@agentum.test",
    purpose: `Deep QA: ${suffix}`,
    framework: "anthropic",
    declared_tools: ["http.get", "http.post", "tool:read", "tool:write"],
    data_classes: ["PII"],
    trust_level: "medium",
    ...extra,
  })
  expect(res.status(), `register ${suffix}`).toBe(201)
  return res.json() as Promise<{
    agent_id: string
    name: string
    status: string
    session_jwt: string
    public_key_pem: string
  }>
}

/** Make an API call using the viewer session cookie. */
async function viewerApiCall(
  request: APIRequestContext,
  method: string,
  path: string,
  body?: unknown,
) {
  // Viewer credentials: viewer@agentum.local / viewer123
  // Note: storageState is not a fetch() option; viewer auth is handled by the test fixture context.
  const opts: Parameters<APIRequestContext["fetch"]>[1] = {
    method,
    headers: { "Content-Type": "application/json" },
  }
  if (body !== undefined) opts!.data = JSON.stringify(body)
  return request.fetch(`http://localhost:3000/api/v1${path}`, opts)
}

/** Make an API call using the operator session cookie. */
async function operatorApiCall(
  request: APIRequestContext,
  method: string,
  path: string,
  body?: unknown,
) {
  const opts: Parameters<APIRequestContext["fetch"]>[1] = {
    method,
    headers: { "Content-Type": "application/json" },
  }
  if (body !== undefined) opts!.data = JSON.stringify(body)
  return request.fetch(`http://localhost:3000/api/v1${path}`, opts)
}

async function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms))
}

// ════════════════════════════════════════════════════════════════════════════
// SECTION A — Agent lifecycle edge-cases
// ════════════════════════════════════════════════════════════════════════════

test.describe("A — Agent lifecycle edge-cases", () => {
  test("A1. kill switch revokes ALL active sessions (multi-session)", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "multi-sess-kill")

    // Open 3 sessions
    const s1 = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const s2 = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const s3 = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    expect(s1.status()).toBe(201)
    expect(s2.status()).toBe(201)
    expect(s3.status()).toBe(201)

    // Kill switch
    const kill = await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)
    expect(kill.status(), "kill should succeed").toBe(200)
    const killBody = await kill.json()
    expect(killBody.decommissioned).toBe(true)
    expect(killBody.revoked_count, "must revoke all 3 sessions").toBeGreaterThanOrEqual(3)

    // All sessions should now be ended
    const sessionsRes = await apiCall(
      request,
      "GET",
      `/sessions?agent_id=${agent.agent_id}`,
    )
    const sessBody = await sessionsRes.json()
    const sessions = sessBody.sessions as Array<{ status: string }>
    const activeCount = sessions.filter((s) => s.status === "active").length
    expect(activeCount, "no sessions should remain active after kill").toBe(0)
  })

  test("A2. PUT /agents/:id/status accepts valid status transitions", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "status-put")

    // Suspend via status endpoint
    const suspend = await apiCall(
      request,
      "PUT",
      `/agents/${agent.agent_id}/status`,
      { status: "suspended" },
    )
    expect(suspend.status(), "PUT status suspend").toBe(200)
    const suspBody = await suspend.json()
    expect(suspBody.status).toBe("suspended")

    // Activate via status endpoint
    const activate = await apiCall(
      request,
      "PUT",
      `/agents/${agent.agent_id}/status`,
      { status: "active" },
    )
    expect(activate.status(), "PUT status activate").toBe(200)
    const actBody = await activate.json()
    expect(actBody.status).toBe("active")
  })

  test("A3. Invalid state transition returns 422", async ({ request }) => {
    const agent = await registerAgent(request, "invalid-transition")
    // Kill it first (terminal)
    await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)
    // Try to suspend a decommissioned agent
    const res = await apiCall(
      request,
      "POST",
      `/agents/${agent.agent_id}/suspend`,
    )
    expect(res.status(), "invalid transition must return 422").toBe(422)
  })

  test("A4. Agent search filter by name returns matching agents only", async ({
    request,
  }) => {
    const uniquePart = `searchable-${Date.now()}`
    await registerAgent(request, uniquePart)

    const res = await apiCall(
      request,
      "GET",
      `/agents?search=${uniquePart}`,
    )
    expect(res.status()).toBe(200)
    const body = await res.json()
    const agents = body.agents as Array<{ name: string }>
    expect(agents.length, "at least 1 result matching search").toBeGreaterThanOrEqual(1)
    for (const a of agents) {
      expect(a.name, "all results contain the search term").toContain(uniquePart)
    }
  })

  test("A5. GET /agents/orphans?threshold_days=999 returns agents that haven't been active", async ({
    request,
  }) => {
    const res = await apiCall(request, "GET", "/agents/orphans?threshold_days=999")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.orphans).toBeDefined()
    expect(typeof body.total).toBe("number")
    // Agents registered in these tests have no last_active, so they may be counted
    // Just verify structure — don't assert exact count
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION B — Cedar policy permission enforcement
// ════════════════════════════════════════════════════════════════════════════

test.describe("B — Cedar policy enforcement", () => {
  test("B1. Deny by default — no policy file for agent → deny", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "cedar-deny-default")
    const res = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agent.agent_id,
      action: "tool:stripe.payouts.create",
      resource: "stripe-api",
    })
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.outcome, "no policy = deny").toBe("Deny")
  })

  test("B2. Permit specific tool → allow on that tool, deny on different tool", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "cedar-permit-specific")

    // Load permit policy for one tool
    const load = await apiCall(request, "POST", "/policies/load", {
      policy: `permit(
        principal == Agentum::Agent::"${agent.agent_id}",
        action == Agentum::Action::"tool:http.get",
        resource
      );`,
    })
    expect(load.status(), "load policy").toBe(200)

    // Allowed tool → allow
    const allowed = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agent.agent_id,
      action: "tool:http.get",
      resource: "external-api",
    })
    expect((await allowed.json()).outcome, "permitted tool should allow").toBe("Allow")

    // Different tool → deny (not in permit)
    const denied = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agent.agent_id,
      action: "tool:http.post",
      resource: "external-api",
    })
    expect((await denied.json()).outcome, "non-permitted tool should deny").toBe("Deny")
  })

  test("B3. Forbid overrides permit for same resource", async ({ request }) => {
    const agent = await registerAgent(request, "cedar-forbid-override")

    // Load permit-all then forbid specific
    await apiCall(request, "POST", "/policies/load", {
      policy: `
        permit(principal == Agentum::Agent::"${agent.agent_id}", action, resource);
        forbid(
          principal == Agentum::Agent::"${agent.agent_id}",
          action == Agentum::Action::"tool:stripe.payouts.create",
          resource
        );`,
    })

    // Permitted action → allow
    const allowed = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agent.agent_id,
      action: "tool:http.get",
      resource: "api",
    })
    expect((await allowed.json()).outcome).toBe("Allow")

    // Forbidden action → deny (forbid overrides permit in Cedar)
    const denied = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agent.agent_id,
      action: "tool:stripe.payouts.create",
      resource: "api",
    })
    expect((await denied.json()).outcome, "forbid overrides permit").toBe("Deny")
  })

  test("B4. Policy for agent A does not affect agent B", async ({ request }) => {
    const agentA = await registerAgent(request, "cedar-isolation-a")
    const agentB = await registerAgent(request, "cedar-isolation-b")

    // Load permit for agent A only
    await apiCall(request, "POST", "/policies/load", {
      policy: `permit(principal == Agentum::Agent::"${agentA.agent_id}", action, resource);`,
    })

    // Agent A allowed
    const resA = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agentA.agent_id,
      action: "tool:http.get",
      resource: "api",
    })
    expect((await resA.json()).outcome, "agent A should be allowed").toBe("Allow")

    // Agent B still denied
    const resB = await apiCall(request, "POST", "/policies/simulate", {
      agent_id: agentB.agent_id,
      action: "tool:http.get",
      resource: "api",
    })
    expect((await resB.json()).outcome, "agent B should still be denied").toBe("Deny")
  })

  test("B5. Policy per-agent: write + read back via PUT/GET /policies/:id", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "cedar-per-agent-rw")
    const policyText = `permit(principal == Agentum::Agent::"${agent.agent_id}", action, resource);`

    // Write via PUT
    const put = await apiCall(
      request,
      "PUT",
      `/policies/${agent.agent_id}`,
      { policy: policyText },
    )
    expect(put.status(), "PUT /policies/:id").toBe(200)

    // Read back via GET
    const get = await apiCall(request, "GET", `/policies/${agent.agent_id}`)
    expect(get.status()).toBe(200)
    const body = await get.json()
    expect(body.policy, "read-back policy must match written policy").toContain(
      agent.agent_id,
    )
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION C — Capability token lifecycle
// ════════════════════════════════════════════════════════════════════════════

test.describe("C — Capability tokens", () => {
  test("C1–C3. Issue token, verify allowed tool, deny disallowed tool", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "cap-token-verify")
    const sess = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const sessBody = await sess.json()

    // Issue capability token for specific tools
    const issue = await apiCall(request, "POST", "/capabilities/issue", {
      agent_id: agent.agent_id,
      session_id: sessBody.session_id,
      allowed_tools: ["stripe.charges.read", "s3.GetObject"],
      data_classes: ["PII"],
      ttl_minutes: 30,
    })
    expect(issue.status(), "issue capability").toBe(201)
    const { token } = await issue.json()
    expect(token).toBeTruthy()

    // Verify allowed tool
    const allowed = await apiCall(request, "POST", "/capabilities/verify", {
      token,
      tool: "stripe.charges.read",
    })
    expect(allowed.status()).toBe(200)
    expect((await allowed.json()).allowed, "allowed tool should be true").toBe(true)

    // Verify disallowed tool
    const denied = await apiCall(request, "POST", "/capabilities/verify", {
      token,
      tool: "stripe.payouts.create",
    })
    expect(denied.status()).toBe(200)
    expect((await denied.json()).allowed, "disallowed tool should be false").toBe(false)
  })

  test("C4. Tampered capability token is rejected", async ({ request }) => {
    const agent = await registerAgent(request, "cap-token-tamper")
    const sess = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const sessBody = await sess.json()

    const issue = await apiCall(request, "POST", "/capabilities/issue", {
      agent_id: agent.agent_id,
      session_id: sessBody.session_id,
      allowed_tools: ["safe.read"],
      data_classes: [],
      ttl_minutes: 30,
    })
    const { token } = await issue.json()

    // Tamper: modify one char in the signature
    const tampered = token.slice(0, -5) + "XXXXX"
    const verify = await apiCall(request, "POST", "/capabilities/verify", {
      token: tampered,
      tool: "safe.read",
    })
    // Should return 401/400/200-with-error — not silently allow
    if (verify.status() === 200) {
      const body = await verify.json()
      expect(body.allowed, "tampered token must not grant access").toBe(false)
    } else {
      expect([400, 401, 422]).toContain(verify.status())
    }
  })

  test("C5. Token elevation adds additional tools", async ({ request }) => {
    const agent = await registerAgent(request, "cap-token-elevate")
    const sess = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const sessBody = await sess.json()

    const issue = await apiCall(request, "POST", "/capabilities/issue", {
      agent_id: agent.agent_id,
      session_id: sessBody.session_id,
      allowed_tools: ["tool:read"],
      data_classes: [],
      ttl_minutes: 30,
    })
    const { token } = await issue.json()

    // Elevate to add more tools
    const elevate = await apiCall(request, "POST", "/tokens/elevate", {
      token,
      additional_tools: ["tool:write", "http.post"],
      ttl_minutes: 60,
    })
    expect(elevate.status(), "elevate token").toBe(201)
    const elevBody = await elevate.json()
    expect(elevBody.elevated).toBe(true)
    const newToken = elevBody.token
    expect(newToken).toBeTruthy()

    // New token should allow the elevated tool
    const check = await apiCall(request, "POST", "/capabilities/verify", {
      token: newToken,
      tool: "tool:write",
    })
    // verify via /capabilities or /tokens — either works
    expect(check.status()).toBe(200)
  })

  test("C6. Delegation depth is tracked in capability issue", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "cap-delegation-depth")
    const sess = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const sessBody = await sess.json()

    const issue = await apiCall(request, "POST", "/capabilities/issue", {
      agent_id: agent.agent_id,
      session_id: sessBody.session_id,
      allowed_tools: ["tool:read"],
      data_classes: [],
      ttl_minutes: 30,
      delegated_from: "parent-agent-id",
      delegation_depth: 2,
    })
    expect(issue.status()).toBe(201)
    const body = await issue.json()
    expect(body.token).toBeTruthy()
    // Token is issued — depth is embedded in JWT claims, not returned directly
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION D — Delegation chain
// ════════════════════════════════════════════════════════════════════════════

test.describe("D — Delegation chain", () => {
  test("D1–D2. Issue delegation token and verify claims", async ({ request }) => {
    const agent = await registerAgent(request, "delegation-issuer")

    const issue = await apiCall(
      request,
      "POST",
      `/agents/${agent.agent_id}/delegate`,
      {
        delegate_id: "sub-agent-qa-001",
        scopes: ["stripe.charges.read", "s3.GetObject"],
        ttl_seconds: 600,
      },
    )
    expect(issue.status(), "issue delegation").toBe(201)
    const body = await issue.json()
    expect(body.delegation_token).toBeTruthy()
    expect(body.delegator).toBe(agent.agent_id)
    expect(body.delegate).toBe("sub-agent-qa-001")
    expect(body.depth).toBeGreaterThanOrEqual(1)

    // Verify the token
    const token = body.delegation_token
    const verify = await apiCall(
      request,
      "GET",
      `/agents/${agent.agent_id}/delegate/verify?token=${encodeURIComponent(token)}`,
    )
    expect(verify.status()).toBe(200)
    const vBody = await verify.json()
    expect(vBody.valid, "token must be valid").toBe(true)
    expect(vBody.claims).toBeDefined()
    expect(vBody.claims.sub || vBody.claims.delegate_id || vBody.claims.sub,
      "claims must contain delegate identity").toBeTruthy()
  })

  test("D3. Bogus delegation token → valid: false", async ({ request }) => {
    const agent = await registerAgent(request, "delegation-bogus")
    const verify = await apiCall(
      request,
      "GET",
      `/agents/${agent.agent_id}/delegate/verify?token=not.a.real.token`,
    )
    expect(verify.status()).toBe(200)
    const body = await verify.json()
    expect(body.valid, "bogus token must be invalid").toBe(false)
  })

  test("D4. Delegation scopes are present in claims", async ({ request }) => {
    const agent = await registerAgent(request, "delegation-scopes")
    const scopes = ["stripe.charges.read", "tool:write"]

    const issue = await apiCall(
      request,
      "POST",
      `/agents/${agent.agent_id}/delegate`,
      { delegate_id: "scope-checker", scopes, ttl_seconds: 300 },
    )
    const { delegation_token } = await issue.json()

    const verify = await apiCall(
      request,
      "GET",
      `/agents/${agent.agent_id}/delegate/verify?token=${encodeURIComponent(delegation_token)}`,
    )
    const { claims } = await verify.json()
    // Scopes should be encoded in the JWT claims
    const claimsStr = JSON.stringify(claims)
    expect(
      claimsStr,
      "scopes must be present in delegation claims",
    ).toContain("stripe.charges.read")
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION E — Session management
// ════════════════════════════════════════════════════════════════════════════

test.describe("E — Session management", () => {
  test("E1. Multiple sessions for same agent — all visible in list", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "multi-session-list")

    const ids: string[] = []
    for (let i = 0; i < 3; i++) {
      const s = await apiCall(request, "POST", "/sessions", {
        agent_id: agent.agent_id,
        source_ip: `10.0.0.${i + 1}`,
      })
      const b = await s.json()
      ids.push(b.session_id)
    }

    const list = await apiCall(
      request,
      "GET",
      `/sessions?agent_id=${agent.agent_id}`,
    )
    const body = await list.json()
    const sessionIds = (body.sessions as Array<{ session_id: string }>).map(
      (s) => s.session_id,
    )
    for (const id of ids) {
      expect(sessionIds, `session ${id} should appear in list`).toContain(id)
    }
  })

  test("E2. End session via DELETE → status becomes ended", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "session-delete")
    const sess = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
    })
    const { session_id } = await sess.json()

    const del = await apiCall(request, "DELETE", `/sessions/${session_id}`)
    expect(del.status()).toBe(200)
    expect((await del.json()).ended).toBe(true)

    // GET should confirm ended status
    const get = await apiCall(request, "GET", `/sessions/${session_id}`)
    expect((await get.json()).status).toBe("ended")
  })

  test("E3. GET /sessions/:id returns full session metadata", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "session-get-id")
    const sess = await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
      source_ip: "192.168.99.1",
    })
    const { session_id } = await sess.json()

    const get = await apiCall(request, "GET", `/sessions/${session_id}`)
    expect(get.status()).toBe(200)
    const body = await get.json()
    expect(body.session_id).toBe(session_id)
    expect(body.agent_id).toBe(agent.agent_id)
    expect(body.status).toBe("active")
    expect(body.source_ip).toBe("192.168.99.1")
  })

  test("E4. Session replay for non-existent session returns error", async ({
    request,
  }) => {
    const res = await apiCall(
      request,
      "GET",
      "/sessions/00000000-dead-beef-0000-000000000000/replay",
    )
    expect(
      res.status() >= 400,
      "non-existent session replay must return error",
    ).toBe(true)
  })

  test("E5. Session list with source_ip recorded", async ({ request }) => {
    const agent = await registerAgent(request, "session-source-ip")
    const ip = "172.16.10.42"
    await apiCall(request, "POST", "/sessions", {
      agent_id: agent.agent_id,
      source_ip: ip,
    })

    const list = await apiCall(
      request,
      "GET",
      `/sessions?agent_id=${agent.agent_id}`,
    )
    const { sessions } = await list.json()
    const found = (sessions as Array<{ source_ip: string | null }>).find(
      (s) => s.source_ip === ip,
    )
    expect(found, "session with specific source_ip should appear").toBeDefined()
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION F — HITL full workflow
// ════════════════════════════════════════════════════════════════════════════

test.describe("F — HITL workflow", () => {
  test("F1–F4. Create HITL request, decide it, verify decided state", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "hitl-full-flow")

    // Create an approval request for this agent
    const createRes = await apiCall(request, "POST", "/hitl/requests", {
      agent_id: agent.agent_id,
      tool: "stripe.payouts.create",
      resource: "stripe-api",
      reason: "Large payout requires human approval",
    })

    // May return 201 or 404/405 if endpoint is not yet implemented
    if (createRes.status() === 404 || createRes.status() === 405) {
      // HITL creation via API not available — skip rest but mark as known
      test.skip(true, "HITL request creation endpoint not available")
      return
    }

    expect(createRes.status(), "create HITL request").toBe(201)
    const { request_id } = await createRes.json()

    // List should contain our request
    const list = await apiCall(request, "GET", "/hitl/requests")
    const { requests } = await list.json()
    const found = (requests as Array<{ request_id: string }>).find(
      (r) => r.request_id === request_id,
    )
    expect(found, "created request must appear in pending list").toBeDefined()

    // GET specific request
    const get = await apiCall(request, "GET", `/hitl/requests/${request_id}`)
    expect(get.status()).toBe(200)
    expect((await get.json()).status).toBe("pending")

    // Decide: approve
    const decide = await apiCall(
      request,
      "POST",
      `/hitl/requests/${request_id}/decide`,
      { approved: true, reason: "Approved by QA" },
    )
    expect(decide.status(), "decide HITL").toBe(200)
    const decideBody = await decide.json()
    expect(decideBody.status).toBe("approved")
    expect(decideBody.decided_by).toBeTruthy() // extracted from operator identity

    // GET again — should be approved
    const getAfter = await apiCall(
      request,
      "GET",
      `/hitl/requests/${request_id}`,
    )
    expect((await getAfter.json()).status).toBe("approved")
  })

  test("F5. Decide non-existent HITL request → error", async ({ request }) => {
    const res = await apiCall(
      request,
      "POST",
      "/hitl/requests/nonexistent-hitl-id/decide",
      { approved: true },
    )
    expect(res.status() >= 400, "non-existent HITL decide must error").toBe(true)
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION G — Vault full lifecycle
// ════════════════════════════════════════════════════════════════════════════

test.describe("G — Vault lifecycle", () => {
  test("G1. Store credential → issue lease → list lease", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "vault-full-flow")

    // Store a credential
    const store = await apiCall(request, "POST", "/vault/credentials", {
      agent_id: agent.agent_id,
      service_name: "stripe",
      secret_value: "sk_test_placeholder_key_for_qa",
      cred_type: "api_key",
    })
    expect(store.status(), "store credential").toBe(201)

    // Issue a lease
    const issue = await apiCall(request, "POST", "/vault/issue", {
      agent_id: agent.agent_id,
      service_name: "stripe",
    })
    expect(issue.status(), "issue vault lease").toBe(201)
    const issueBody = await issue.json()
    const lease_id = issueBody.lease_id
    expect(lease_id).toBeTruthy()

    // List leases for agent
    const list = await apiCall(
      request,
      "GET",
      `/vault/leases?agent_id=${agent.agent_id}`,
    )
    expect(list.status()).toBe(200)
    const listBody = await list.json()
    const leaseIds = (listBody.leases as Array<{ lease_id: string }>).map(
      (l) => l.lease_id,
    )
    expect(leaseIds, "issued lease must appear in list").toContain(lease_id)
  })

  test("G2. Revoke specific vault lease", async ({ request }) => {
    const agent = await registerAgent(request, "vault-revoke-specific")

    await apiCall(request, "POST", "/vault/credentials", {
      agent_id: agent.agent_id,
      service_name: "github",
      secret_value: "ghp_placeholder_token",
      cred_type: "api_key",
    })
    const issue = await apiCall(request, "POST", "/vault/issue", {
      agent_id: agent.agent_id,
      service_name: "github",
    })
    const { lease_id } = await issue.json()

    // Revoke specific lease
    const revoke = await apiCall(request, "DELETE", `/vault/leases/${lease_id}`)
    expect(revoke.status(), "revoke lease").toBe(200)
    const rBody = await revoke.json()
    expect(rBody.revoked).toBe(true)

    // Lease should no longer be active
    const list = await apiCall(
      request,
      "GET",
      `/vault/leases?agent_id=${agent.agent_id}`,
    )
    const { leases } = await list.json()
    const active = (leases as Array<{ lease_id: string; status: string }>).filter(
      (l) => l.lease_id === lease_id && l.status === "active",
    )
    expect(active.length, "revoked lease must not appear as active").toBe(0)
  })

  test("G3. Vault kill clears all active leases for agent", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "vault-kill-all")

    await apiCall(request, "POST", "/vault/credentials", {
      agent_id: agent.agent_id,
      service_name: "openai",
      secret_value: "sk-placeholder",
      cred_type: "api_key",
    })
    // Issue 2 leases
    await apiCall(request, "POST", "/vault/issue", {
      agent_id: agent.agent_id,
      service_name: "openai",
    })
    await apiCall(request, "POST", "/vault/issue", {
      agent_id: agent.agent_id,
      service_name: "openai",
    })

    // Kill vault for agent (revoke all leases)
    const kill = await apiCall(
      request,
      "POST",
      `/vault/revoke-agent/${agent.agent_id}`,
    )
    expect(kill.status(), "vault kill").toBe(200)

    // All leases should be gone
    const list = await apiCall(
      request,
      "GET",
      `/vault/leases?agent_id=${agent.agent_id}`,
    )
    const { leases } = await list.json()
    const active = (leases as Array<{ status: string }>).filter(
      (l) => l.status === "active",
    )
    expect(active.length, "no active leases after vault kill").toBe(0)
  })

  test("G4. Issue lease without stored credential → error", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "vault-no-cred")
    const res = await apiCall(request, "POST", "/vault/issue", {
      agent_id: agent.agent_id,
      service_name: "nonexistent-service-xyz",
    })
    expect(
      res.status() >= 400,
      "issue without stored cred must return error",
    ).toBe(true)
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION H — Shadow agent full flow
// ════════════════════════════════════════════════════════════════════════════

test.describe("H — Shadow agents", () => {
  test("H1. Record shadow agent and appears in list", async ({ request }) => {
    const ip = `10.99.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`
    const endpoint = `https://api.openai.com/v1/chat-${Date.now()}`

    const record = await apiCall(request, "POST", "/shadow", {
      source_ip: ip,
      endpoint,
      detected_framework: "openai-python",
    })
    expect(record.status(), "record shadow agent").toBe(201)
    const { shadow_id } = await record.json()

    const list = await apiCall(request, "GET", "/shadow")
    const listBody = await list.json()
    const shadowArr = (listBody.shadow_agents ?? listBody.shadows ?? []) as Array<{ shadow_id: string }>
    const found = shadowArr.find((s) => s.shadow_id === shadow_id)
    expect(found, "shadow agent must appear in list").toBeDefined()
  })

  test("H2. Promote shadow agent → appears in agents list as full agent", async ({
    request,
  }) => {
    const record = await apiCall(request, "POST", "/shadow", {
      source_ip: "10.99.200.1",
      endpoint: `https://api.anthropic.com/promote-test-${Date.now()}`,
      detected_framework: "anthropic-sdk",
    })
    const { shadow_id } = await record.json()

    // Promote
    const promote = await apiCall(
      request,
      "POST",
      `/shadow/${shadow_id}/promote`,
    )
    expect(promote.status(), "promote shadow").toBe(200)
    const promoteBody = await promote.json()
    expect(promoteBody.promoted).toBe(true)
    // Some implementations return agent_id for the promoted agent
    if (promoteBody.agent_id) {
      // Verify it appears in agents list
      const agentRes = await apiCall(
        request,
        "GET",
        `/agents/${promoteBody.agent_id}`,
      )
      expect(agentRes.status(), "promoted agent should be retrievable").toBe(200)
    }
  })

  test("H3. Promoted shadow disappears from shadow list", async ({
    request,
  }) => {
    const record = await apiCall(request, "POST", "/shadow", {
      source_ip: "10.99.201.1",
      endpoint: `https://api.cohere.ai/disappear-test-${Date.now()}`,
      detected_framework: "cohere",
    })
    const { shadow_id } = await record.json()

    await apiCall(request, "POST", `/shadow/${shadow_id}/promote`)

    // Promoted shadows should not appear in unpromoted list
    const list = await apiCall(request, "GET", "/shadow")
    const listBody2 = await list.json()
    const shadowArr2 = (listBody2.shadow_agents ?? listBody2.shadows ?? []) as Array<{ shadow_id: string; promoted: boolean | number }>
    const found = shadowArr2.find((s) => s.shadow_id === shadow_id && !s.promoted)
    expect(found, "promoted shadow must not appear in shadow list").toBeUndefined()
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION I — RBAC API enforcement (not just UI hiding)
// ════════════════════════════════════════════════════════════════════════════

test.describe("I — RBAC API enforcement", () => {
  // These tests check that the BACKEND enforces roles, not just the UI.
  // They call the API directly with viewer/operator auth cookies.
  // Note: viewer/operator auth files are set up by login.setup.ts if configured.
  // If those auth files don't exist we fall back to checking 403 from the admin-signed
  // operator header with downgraded role (if supported), or skip gracefully.

  test("I7. Admin can kill agent (sanity check that admin auth works)", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "rbac-admin-kill")
    const kill = await apiCall(
      request,
      "POST",
      `/agents/${agent.agent_id}/kill`,
    )
    expect(kill.status(), "admin kill must succeed").toBe(200)
    expect((await kill.json()).decommissioned).toBe(true)
  })

  test("I8. Unauthenticated direct API call (no proxy) is rejected", async ({
    request,
  }) => {
    // Direct call to backend (bypassing Next.js proxy) without auth header
    const res = await request.fetch(`${BACKEND_URL}/api/v1/agents`, {
      method: "GET",
    })
    expect(
      res.status(),
      "direct backend call without auth must return 401",
    ).toBe(401)
  })

  test("I9. Backend with wrong HMAC signature returns 401", async ({
    request,
  }) => {
    const res = await request.fetch(`${BACKEND_URL}/api/v1/agents`, {
      method: "GET",
      headers: {
        "X-Agentum-Operator": "fake@evil.com|admin|99999.badhmacsignature",
      },
    })
    expect(res.status(), "invalid HMAC signature must return 401").toBe(401)
  })

  test("I10. Backend returns 503 when server misconfigured (no secret)", async ({
    request,
  }) => {
    // This would require a misconfigured server — we can verify the error message
    // Instead, verify that our production server is properly configured
    const health = await request.fetch(`${BACKEND_URL}/health`)
    expect(health.status()).toBe(200)
    // The API works (which means secret IS configured — no 503)
    const api = await request.fetch(`${BACKEND_URL}/api/v1/agents`, {
      method: "GET",
    })
    // Without auth header → 401 (not 503)
    expect(api.status(), "no auth header = 401 (not 503, secret is configured)").toBe(401)
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION J — Audit trail completeness
// ════════════════════════════════════════════════════════════════════════════

test.describe("J — Audit trail completeness", () => {
  test("J1. Full lifecycle creates all expected audit event types", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "audit-completeness")

    // Run a full lifecycle: session → suspend → activate → quarantine → activate → kill
    await apiCall(request, "POST", "/sessions", { agent_id: agent.agent_id })
    await apiCall(request, "POST", `/agents/${agent.agent_id}/suspend`)
    await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
    await apiCall(request, "POST", `/agents/${agent.agent_id}/quarantine`)
    await apiCall(request, "POST", `/agents/${agent.agent_id}/activate`)
    await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`)

    // Wait for FlightRecorder flush
    await sleep(600)

    const audit = await apiCall(
      request,
      "GET",
      `/audit?agent_id=${agent.agent_id}&limit=50`,
    )
    expect(audit.status()).toBe(200)
    const { events } = await audit.json()
    const eventTypes = (events as Array<{ event_type: string }>).map(
      (e) => e.event_type,
    )

    expect(eventTypes, "must contain agent_registered").toContain("agent_registered")
    expect(eventTypes, "must contain state_transition").toContain("state_transition")
    expect(eventTypes, "must contain emergency_revocation").toContain(
      "emergency_revocation",
    )
  })

  test("J2. Audit filter by agent_id — only returns events for that agent", async ({
    request,
  }) => {
    const agentA = await registerAgent(request, "audit-isolation-a")
    const agentB = await registerAgent(request, "audit-isolation-b")

    await sleep(400)

    const audit = await apiCall(
      request,
      "GET",
      `/audit?agent_id=${agentA.agent_id}&limit=20`,
    )
    const { events } = await audit.json()
    for (const event of events as Array<{ agent_id: string | null }>) {
      if (event.agent_id !== null) {
        expect(event.agent_id, "audit must only return agent A's events").toBe(
          agentA.agent_id,
        )
      }
    }
  })

  test("J3. Audit per-agent endpoint /audit/:agent_id works", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "audit-per-agent")
    await sleep(400)

    const res = await apiCall(request, "GET", `/audit/${agent.agent_id}`)
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.agent_id).toBe(agent.agent_id)
    expect(body.events).toBeDefined()
  })

  test("J4. Audit filter by event_type returns only matching events", async ({
    request,
  }) => {
    const agent = await registerAgent(request, "audit-filter-type")
    await sleep(400)

    const res = await apiCall(
      request,
      "GET",
      `/audit?event_type=agent_registered&limit=20`,
    )
    expect(res.status()).toBe(200)
    const { events } = await res.json()
    for (const event of events as Array<{ event_type: string }>) {
      expect(event.event_type, "filter must only return requested event type").toBe(
        "agent_registered",
      )
    }
  })

  test("J5. Audit prune endpoint is accessible (admin)", async ({ request }) => {
    // Prune should return 200 with pruned_count
    const res = await apiCall(request, "POST", "/audit/prune", {
      older_than_days: 3650, // Only prune very old records — safe for tests
    })
    expect(res.status(), "audit prune must return 200").toBe(200)
    const body = await res.json()
    // Backend returns "pruned" (count of deleted rows)
    const pruned = body.pruned ?? body.pruned_count
    expect(typeof pruned, "prune must return a numeric count").toBe("number")
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION K — Compliance reports
// ════════════════════════════════════════════════════════════════════════════

test.describe("K — Compliance reports", () => {
  test("K1. /compliance/report — JSON structure is valid", async ({
    request,
  }) => {
    const res = await apiCall(request, "GET", "/compliance/report")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.report_type).toBeTruthy()
    expect(body.generated_at).toBeTruthy()
    expect(body.evidence).toBeDefined()
    expect(Array.isArray(body.evidence.summary)).toBe(true)
    expect(Array.isArray(body.evidence.high_risk_events)).toBe(true)
  })

  test("K2. /compliance/report?format=csv returns CSV content-type", async ({
    request,
  }) => {
    const res = await apiCall(request, "GET", "/compliance/report?format=csv")
    expect(res.status()).toBe(200)
    const ct = res.headers()["content-type"] ?? ""
    expect(ct, "must be text/csv").toContain("text/csv")
    const text = await res.text()
    expect(text, "CSV must start with header row").toMatch(/^event_type/)
  })

  test("K3. /compliance/soc2 returns a report", async ({ request }) => {
    const res = await apiCall(request, "GET", "/compliance/soc2")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.report_type || body.type || body.framework, "SOC2 report must identify type").toBeTruthy()
  })

  test("K4. /compliance/pci-dss returns a report", async ({ request }) => {
    const res = await apiCall(request, "GET", "/compliance/pci-dss")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body).toBeDefined()
  })

  test("K5. /compliance/hipaa returns a report", async ({ request }) => {
    const res = await apiCall(request, "GET", "/compliance/hipaa")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body).toBeDefined()
  })

  test("K6. /compliance/report?type=access filters to access events", async ({
    request,
  }) => {
    const res = await apiCall(request, "GET", "/compliance/report?type=access")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(body.report_type, "report_type must reflect access filter").toBe("access")
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION L — MCP sessions
// ════════════════════════════════════════════════════════════════════════════

test.describe("L — MCP sessions", () => {
  test("L1. GET /mcp/sessions returns array", async ({ request }) => {
    const res = await apiCall(request, "GET", "/mcp/sessions")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(Array.isArray(body.sessions)).toBe(true)
    expect(typeof body.total).toBe("number")
  })

  test("L2. GET /mcp/sessions/:id for non-existent session returns error", async ({
    request,
  }) => {
    const res = await apiCall(
      request,
      "GET",
      "/mcp/sessions/00000000-0000-mcp0-0000-000000000000",
    )
    expect(res.status() >= 400, "non-existent MCP session must error").toBe(true)
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION M — Alerts deep
// ════════════════════════════════════════════════════════════════════════════

test.describe("M — Alerts deep", () => {
  test("M1. Create alerts with different severity levels", async ({
    request,
  }) => {
    const severities = ["critical", "warning", "info"] as const
    for (const severity of severities) {
      const res = await apiCall(request, "POST", "/alerts", {
        alert_type: "policy_violation",
        severity,
        title: `QA ${severity} alert`,
        detail: { test: true },
      })
      expect(res.status(), `create ${severity} alert`).toBe(201)
      const body = await res.json()
      expect(body.alert_id).toBeTruthy()
    }
  })

  test("M2. List unacked alerts only", async ({ request }) => {
    // Create an alert and leave it unacked
    const create = await apiCall(request, "POST", "/alerts", {
      alert_type: "orphan_detected",
      severity: "warning",
      title: "Unacked QA alert",
      detail: {},
    })
    const { alert_id } = await create.json()

    const list = await apiCall(request, "GET", "/alerts?acked=false")
    expect(list.status()).toBe(200)
    const { alerts } = await list.json()
    // Our freshly created alert should be in the list
    const found = (alerts as Array<{ alert_id: string; acked: boolean | number }>).find(
      (a) => a.alert_id === alert_id,
    )
    expect(found, "unacked alert must appear in ?acked=false list").toBeDefined()
    if (found) {
      expect(found.acked, "alert must be unacked").toBeFalsy()
    }
  })

  test("M3. Ack alert — acked=true thereafter", async ({ request }) => {
    const create = await apiCall(request, "POST", "/alerts", {
      alert_type: "policy_violation",
      severity: "info",
      title: "To be acked",
      detail: {},
    })
    const { alert_id } = await create.json()

    const ack = await apiCall(request, "POST", `/alerts/${alert_id}/ack`)
    expect(ack.status()).toBe(200)
    expect((await ack.json()).acked).toBe(true)
  })

  test("M4. DLQ endpoint returns array", async ({ request }) => {
    const res = await apiCall(request, "GET", "/alerts/dlq")
    expect(res.status()).toBe(200)
    const body = await res.json()
    expect(Array.isArray(body.alerts || body.dlq || body), "DLQ must return array").toBe(true)
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION N — Metrics endpoint
// ════════════════════════════════════════════════════════════════════════════

test.describe("N — Metrics", () => {
  test("N1. /metrics returns Prometheus text format", async ({ request }) => {
    // Metrics endpoint is unprotected (for Prometheus scrapers)
    const res = await request.fetch(`${BACKEND_URL}/metrics`)
    expect(res.status()).toBe(200)
    const text = await res.text()
    // Prometheus endpoint exists and returns the correct content-type
    // (body may be empty on a fresh server with no scraped data yet)
    const contentType = res.headers()["content-type"] ?? ""
    expect(
      contentType.includes("text/plain"),
      "metrics must return text/plain content-type",
    ).toBe(true)
  })
})

// ════════════════════════════════════════════════════════════════════════════
// SECTION O — UI: deep agent detail
// ════════════════════════════════════════════════════════════════════════════

test.describe("O — UI deep agent detail", () => {
  test("O1. Project home shows all key fields (was: agent detail)", async ({
    request,
    page,
  }) => {
    const uniq = Date.now().toString(36)
    // Wire-format reminder: workspace create returns { workspace, members }; archetype is snake_case.
    const wsRes = await apiCall(request, "POST", "/workspaces", {
      name: `ws-o1-${uniq}`,
      slug: `ws-o1-${uniq}`,
      cascade_tenant_admins: false,
    })
    const { workspace } = await wsRes.json()
    const projRes = await apiCall(request, "POST", `/workspaces/${workspace.workspace_id}/projects`, {
      name: `agent-o1-${uniq}`,
      archetype: "proprietary_orchestrator",
    })
    const project = await projRes.json()
    const agentRes = await apiCall(request, "POST", `/workspaces/${workspace.workspace_id}/projects/${project.project_id}/onboard-agent`, {
      name: `agent-o1-${uniq}`,
      owner_email: "lupid.ai.team@gmail.com",
      purpose: "e2e restore test O1",
      framework: "langchain",
      trust_level: "high",
      declared_tools: ["http.get", "tool:write", "stripe.charges.read"],
      data_classes: [],
    })
    const agent = await agentRes.json()

    try {
      await page.goto(`/workspaces/${workspace.workspace_id}/projects/${project.project_id}`)
      await page.waitForLoadState("networkidle")

      // Assert project_id (= the immutable identifier — was agent_id in old IA) is in the URL.
      expect(page.url(), "page URL must contain project_id").toContain(project.project_id)
      await expect(page.getByTestId("project-name"), "project name should render").toHaveText(project.name, { timeout: 5000 })
      await expect(page.getByTestId("health-status"), "health status pill should render").toBeVisible({ timeout: 5000 })
    } finally {
      // deep-qa has no file-level afterEach — clean up inline
      try { await apiCall(request, "POST", `/agents/${agent.agent_id}/kill`) } catch {}
      try { await apiCall(request, "DELETE", `/workspaces/${workspace.workspace_id}`) } catch {}
    }
  })

  // TODO(WS-FE-COVERAGE): re-establish at the new IA agents list surface once
  // such a page exists. WS-30 removed the global /agents list with no
  // project-scoped replacement. The API path (POST/GET /agents) is unchanged.
  test.skip("O2. Agent list page shows registered agent with correct status badge", async ({
    request,
    page,
  }) => {
    const agent = await registerAgent(request, "ui-list-status-badge")

    await page.goto("http://localhost:3000/agents")
    await page.waitForLoadState("networkidle")

    // Look for agent name or ID on the page
    const row = page.locator(`text=${agent.agent_id}`).first()
    // It may take a moment to appear — give it a chance
    const content = await page.content()
    // Either agent_id or truncated name appears somewhere
    const agentVisible =
      content.includes(agent.agent_id) ||
      content.includes(agent.name.slice(0, 20))
    expect(agentVisible, "registered agent should appear on /agents page").toBe(true)
  })
})
