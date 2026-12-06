import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * Tool Call Logging — end-to-end audit trail verification.
 *
 * Tests that BLOCKED tool calls (mcp_tool_deny) are properly written to the
 * audit log and queryable via the API, confirming they will appear in the
 * dashboard audit table.
 *
 * Routes:
 *   POST /mcp/tool-calls  — operator-authenticated SDK recording endpoint
 *   GET  /audit           — query audit log (operator-authenticated)
 *   POST /api/v1/audit/ingest — agent-JWT-authenticated ingest (versioned path only)
 */

// Small helper — wait for FlightRecorder to flush (it batches at 100 ms)
const flush = () => new Promise(r => setTimeout(r, 700));

test.describe('Tool Call Blocking — Audit Trail', () => {
  // ─── A: Blocked tool call via operator endpoint ─────────────────────────────

  test('Blocked tool call (mcp_tool_deny) is recorded and queryable in audit log', async ({ request }) => {
    // 1. Register an agent and start a session
    const agent = await registerAgent(request, {
      declared_tools: ['tool:read', 'tool:write', 'tool:admin'],
    });
    const session = await startSession(request, agent.agent_id);

    // 2. Record a DENIED tool call via the operator endpoint
    const denyRes = await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        tool_name: 'tool:admin',
        server_url: 'mcp://internal-tools',
        outcome: 'deny',
        detail: {
          reason: 'cedar_policy_denied',
          action: 'tool:admin',
          resource: 'api://secrets',
        },
      },
    });
    expect(denyRes.status()).toBe(200);
    const denyBody = await denyRes.json();
    // Response shape: { recorded: true, session_id, tool_name, outcome }
    expect(denyBody.recorded).toBe(true);
    expect(denyBody.outcome).toBe('deny');

    // 3. Wait for FlightRecorder to flush, then query the audit log
    await flush();

    const auditRes = await request.get(
      `${BASE}/audit?agent_id=${agent.agent_id}&limit=50`
    );
    expect(auditRes.status()).toBe(200);
    const auditBody = await auditRes.json();
    expect(Array.isArray(auditBody.events)).toBe(true);

    // 4. The mcp_tool_deny event must appear
    const denyEvent = auditBody.events.find(
      (e: { event_type: string }) => e.event_type === 'mcp_tool_deny'
    );
    expect(denyEvent).toBeTruthy();
    expect(denyEvent.agent_id).toBe(agent.agent_id);
    expect(denyEvent.outcome).toBe('deny');
    expect(denyEvent.tool).toBe('tool:admin');
    // mcp_tool_deny risk score is elevated (0.85 after backend fix)
    expect(denyEvent.risk_score).toBeGreaterThan(0.5);
  });

  // ─── B: Allowed tool call is distinguishable from blocked ───────────────────

  test('Allowed tool call (mcp_tool_call) is recorded with correct outcome', async ({ request }) => {
    const agent = await registerAgent(request, {
      declared_tools: ['tool:read'],
    });
    const session = await startSession(request, agent.agent_id);

    // Record an ALLOWED tool call
    const allowRes = await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        tool_name: 'tool:read',
        server_url: 'mcp://internal-tools',
        outcome: 'allow',
        detail: { resource: 'api://data' },
      },
    });
    expect(allowRes.status()).toBe(200);
    const allowBody = await allowRes.json();
    expect(allowBody.recorded).toBe(true);

    await flush();

    const auditRes = await request.get(
      `${BASE}/audit?agent_id=${agent.agent_id}&limit=50`
    );
    expect(auditRes.status()).toBe(200);
    const auditBody = await auditRes.json();

    const allowEvent = auditBody.events.find(
      (e: { event_type: string }) => e.event_type === 'mcp_tool_call'
    );
    expect(allowEvent).toBeTruthy();
    // REST endpoint passes outcome string through as-is
    expect(allowEvent.outcome).toBe('allow');
  });

  // ─── C: Audit endpoint filter by mcp_tool_deny works ───────────────────────

  test('GET /audit?event_type=mcp_tool_deny returns only deny events', async ({ request }) => {
    const res = await request.get(`${BASE}/audit?event_type=mcp_tool_deny&limit=20`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.events)).toBe(true);
    // limit field present (Issue #11 fix)
    expect(typeof body.limit).toBe('number');
    expect(body.limit).toBe(20);
    // Every returned event must be mcp_tool_deny
    for (const ev of body.events) {
      expect(ev.event_type).toBe('mcp_tool_deny');
    }
  });

  // ─── D: Both allow AND deny recorded in a session, both appear in audit ─────

  test('Session records both allowed and blocked tool calls, both appear in audit', async ({ request }) => {
    const agent = await registerAgent(request, {
      declared_tools: ['tool:read', 'tool:write', 'tool:admin'],
    });
    const session = await startSession(request, agent.agent_id);

    // Allowed read
    await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        tool_name: 'tool:read',
        outcome: 'allow',
      },
    });

    // Blocked admin (denied by policy)
    await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        tool_name: 'tool:admin',
        outcome: 'deny',
        detail: { reason: 'cedar_policy_denied' },
      },
    });

    // Second blocked attempt
    await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        tool_name: 'tool:write',
        outcome: 'deny',
        detail: { reason: 'cedar_policy_denied', resource: 'api://prod-db' },
      },
    });

    await flush();

    const auditRes = await request.get(
      `${BASE}/audit?agent_id=${agent.agent_id}&limit=50`
    );
    const { events } = await auditRes.json();

    const denies = events.filter((e: { event_type: string }) => e.event_type === 'mcp_tool_deny');
    const allows = events.filter((e: { event_type: string }) => e.event_type === 'mcp_tool_call');

    // Both types present
    expect(denies.length).toBeGreaterThanOrEqual(2);
    expect(allows.length).toBeGreaterThanOrEqual(1);

    // All deny events have elevated risk score (0.85 after backend fix)
    for (const d of denies) {
      expect(d.risk_score).toBeGreaterThan(0.5);
    }
  });

  // ─── E: Agent JWT ingest endpoint rejects malformed JSON with JSON error ─────

  test('POST /api/v1/audit/ingest with malformed JSON returns JSON 422 (not plain text)', async ({ request }) => {
    // The agent JWT ingest is ONLY at /api/v1/audit/ingest — no bare alias.
    // With bad JSON the ValidJson extractor fires before auth check → 422 JSON.
    const res = await request.post(`http://localhost:7071/api/v1/audit/ingest`, {
      headers: { 'Content-Type': 'application/json' },
      data: '{ bad json }',
    });
    // ValidJson returns 422 with JSON body (not plain text)
    expect(res.status()).toBe(422);
    const ct = res.headers()['content-type'] ?? '';
    expect(ct).toContain('application/json');
    const body = await res.json();
    expect(body.error).toBeTruthy();
    expect(typeof body.error).toBe('string');
  });
});
