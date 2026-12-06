import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * End-to-end happy path: the complete agent lifecycle from registration through kill.
 * This mirrors the integration test happy_path_full_flow but via HTTP.
 */

test.describe('Full Agent Lifecycle (E2E Happy Path)', () => {
  test('Complete lifecycle: register → session → capability → policy → audit → kill', async ({ request }) => {
    // ─── 1. Register agent ──────────────────────────────────────────────────
    const regRes = await request.post(`${BASE}/agents`, {
      data: {
        name: `e2e-agent-${Date.now()}`,
        owner_email: 'e2e@example.com',
        owner_team: 'engineering',
        purpose: 'end-to-end test',
        framework: 'langchain',
        declared_tools: ['tool.read', 'tool.write'],
        data_classes: ['PII'],
        trust_level: 'medium',
      },
    });
    expect(regRes.status()).toBe(201);
    const { agent_id, public_key_pem } = await regRes.json();
    expect(agent_id).toBeTruthy();
    expect(public_key_pem).toContain('PUBLIC KEY');

    // ─── 2. Start session ───────────────────────────────────────────────────
    const sessRes = await request.post(`${BASE}/sessions`, {
      data: { agent_id, source_ip: '10.0.0.1' },
    });
    expect(sessRes.status()).toBe(201);
    const { session_id, jwt } = await sessRes.json();
    expect(session_id).toBeTruthy();
    expect(jwt).toBeTruthy();

    // Verify JWT structure
    const claims = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());
    expect(claims.agent_id).toBe(agent_id);
    expect(claims.session_id).toBe(session_id);

    // ─── 3. Issue capability token ──────────────────────────────────────────
    const capRes = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id,
        session_id,
        allowed_tools: ['tool.read'],
        data_classes: ['PII'],
        ttl_minutes: 30,
      },
    });
    expect(capRes.status()).toBe(201);
    const { token: capToken } = await capRes.json();
    expect(capToken).toBeTruthy();

    // ─── 4. Verify capability (tool allowed) ────────────────────────────────
    const verifyAllowed = await request.post(`${BASE}/capabilities/verify`, {
      data: { token: capToken, tool: 'tool.read' },
    });
    expect(verifyAllowed.status()).toBe(200);
    expect((await verifyAllowed.json()).allowed).toBe(true);

    // Verify capability (tool not allowed)
    const verifyDenied = await request.post(`${BASE}/capabilities/verify`, {
      data: { token: capToken, tool: 'tool.delete' },
    });
    expect((await verifyDenied.json()).allowed).toBe(false);

    // ─── 5. Policy simulation ────────────────────────────────────────────────
    const policyRes = await request.post(`${BASE}/policies/simulate`, {
      data: { agent_id, action: 'tool:read', resource: 'api://data', context: {} },
    });
    expect(policyRes.status()).toBe(200);
    const { outcome } = await policyRes.json();
    expect(['Allow', 'Deny']).toContain(outcome);

    // ─── 6. Query audit log for this agent ──────────────────────────────────
    const auditRes = await request.get(`${BASE}/audit/${agent_id}`);
    expect(auditRes.status()).toBe(200);
    const auditBody = await auditRes.json();
    expect(auditBody.events.length).toBeGreaterThanOrEqual(1);  // at least agent_registered

    // ─── 7. Create delegation ────────────────────────────────────────────────
    const delegateAgent = await registerAgent(request, { name: `delegate-e2e-${Date.now()}` });
    const delRes = await request.post(`${BASE}/agents/${agent_id}/delegate`, {
      data: {
        delegate_id: delegateAgent.agent_id,
        scopes: ['tool.read'],
        ttl_seconds: 300,
      },
    });
    expect(delRes.status()).toBe(201);
    const { delegation_token, depth } = await delRes.json();
    expect(depth).toBe(1);

    // ─── 8. Verify delegation ────────────────────────────────────────────────
    const delVerify = await request.get(
      `${BASE}/agents/${agent_id}/delegate/verify?token=${encodeURIComponent(delegation_token)}`
    );
    expect(delVerify.status()).toBe(200);
    expect((await delVerify.json()).valid).toBe(true);

    // ─── 9. Create alert ─────────────────────────────────────────────────────
    const alertRes = await request.post(`${BASE}/alerts`, {
      data: {
        agent_id,
        alert_type: 'e2e_test',
        severity: 'info',
        title: 'E2E test alert',
        detail: { test: true },
      },
    });
    expect(alertRes.status()).toBe(201);
    const { alert_id } = await alertRes.json();

    // ─── 10. Acknowledge alert ────────────────────────────────────────────────
    const ackRes = await request.post(`${BASE}/alerts/${alert_id}/ack`);
    expect(ackRes.status()).toBe(200);

    // ─── 11. Rotate credentials ───────────────────────────────────────────────
    const rotateRes = await request.post(`${BASE}/agents/${agent_id}/rotate`);
    expect(rotateRes.status()).toBe(200);
    const { public_key_pem: newKey } = await rotateRes.json();
    expect(newKey).not.toBe(public_key_pem);

    // ─── 12. End session ──────────────────────────────────────────────────────
    const endRes = await request.delete(`${BASE}/sessions/${session_id}`);
    expect(endRes.status()).toBe(200);

    // ─── 13. Session replay ───────────────────────────────────────────────────
    const replayRes = await request.get(`${BASE}/sessions/${session_id}/replay`);
    expect(replayRes.status()).toBe(200);

    // ─── 14. Emergency kill ───────────────────────────────────────────────────
    const killRes = await request.post(`${BASE}/agents/${agent_id}/kill`);
    expect(killRes.status()).toBe(200);
    const killBody = await killRes.json();
    expect(killBody.decommissioned).toBe(true);

    // ─── 15. Verify agent is decommissioned ──────────────────────────────────
    const finalAgent = await request.get(`${BASE}/agents/${agent_id}`);
    expect((await finalAgent.json()).status).toBe('decommissioned');

    // ─── 16. Verify killed agent cannot start new session ────────────────────
    const failSess = await request.post(`${BASE}/sessions`, {
      data: { agent_id, source_ip: '127.0.0.1' },
    });
    expect(failSess.status()).toBe(403);
  });
});

test.describe('Compliance E2E', () => {
  test('All three compliance frameworks return valid reports after activity', async ({ request }) => {
    // Generate some agent activity first
    const agent = await registerAgent(request);
    await startSession(request, agent.agent_id);

    // Check all three frameworks
    for (const framework of ['soc2', 'pci-dss', 'hipaa']) {
      const res = await request.get(`${BASE}/compliance/${framework}`);
      expect(res.status()).toBe(200);
      const body = await res.json();
      expect(body.sections.length).toBeGreaterThan(0);
      expect(body.summary.total_controls).toBeGreaterThan(0);
    }
  });
});
