import { test, expect } from '@playwright/test';
import { BASE, registerAgent } from '../helpers';

/**
 * Agent registration, retrieval, lifecycle management
 * Spec: POST /agents, GET /agents, GET /agents/:id, PUT /agents/:id,
 *       PUT /agents/:id/status, POST /agents/:id/kill, POST /agents/:id/rotate,
 *       POST /agents/:id/suspend, POST /agents/:id/activate, POST /agents/:id/quarantine
 */

test.describe('Agent Management', () => {
  let agentId: string;
  let publicKeyPem: string;

  // ── CREATE ──────────────────────────────────────────────────────────────────

  test('POST /agents registers a new agent and returns 201', async ({ request }) => {
    const res = await request.post(`${BASE}/agents`, {
      data: {
        name: `pw-agent-${Date.now()}`,
        owner_email: 'qa@example.com',
        owner_team: 'qa',
        purpose: 'playwright test',
        framework: 'custom',
        declared_tools: ['tool.read'],
        data_classes: ['PII'],
        trust_level: 'medium',
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.agent_id).toBeTruthy();
    expect(body.public_key_pem).toContain('PUBLIC KEY');
    agentId = body.agent_id;
    publicKeyPem = body.public_key_pem;
  });

  test('POST /agents with missing required fields returns 400 or 422', async ({ request }) => {
    const res = await request.post(`${BASE}/agents`, {
      data: { owner_email: 'bad@example.com' },   // missing name, purpose
    });
    expect([400, 422]).toContain(res.status());
  });

  test('POST /agents duplicate name returns 4xx', async ({ request }) => {
    const name = `dup-agent-${Date.now()}`;
    // Register first
    const r1 = await request.post(`${BASE}/agents`, {
      data: { name, owner_email: 'a@b.com', purpose: 'x', framework: 'custom', declared_tools: [], data_classes: [] },
    });
    expect(r1.status()).toBe(201);
    // Register duplicate
    const r2 = await request.post(`${BASE}/agents`, {
      data: { name, owner_email: 'a@b.com', purpose: 'x', framework: 'custom', declared_tools: [], data_classes: [] },
    });
    expect(r2.status()).toBeGreaterThanOrEqual(400);
  });

  // ── LIST ─────────────────────────────────────────────────────────────────────

  test('GET /agents returns agent list', async ({ request }) => {
    const res = await request.get(`${BASE}/agents`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.agents)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('GET /agents?status=active filters by status', async ({ request }) => {
    const res = await request.get(`${BASE}/agents?status=active`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.agents)).toBe(true);
    for (const agent of body.agents) {
      expect(agent.status).toBe('active');
    }
  });

  test('GET /agents?team=qa filters by team', async ({ request }) => {
    const res = await request.get(`${BASE}/agents?team=qa`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.agents)).toBe(true);
  });

  // ── GET BY ID ────────────────────────────────────────────────────────────────

  test('GET /agents/:id returns agent details', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.get(`${BASE}/agents/${agent.agent_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.name).toBeTruthy();
    expect(body.owner_email).toBeTruthy();
    expect(body.trust_level).toBeTruthy();
    expect(body.status).toBe('active');
    expect(body.public_key_pem).toContain('PUBLIC KEY');
  });

  test('GET /agents/:id with unknown ID returns 404', async ({ request }) => {
    const res = await request.get(`${BASE}/agents/00000000-0000-0000-0000-000000000000`);
    expect(res.status()).toBe(404);
    const body = await res.json();
    expect(body.error).toBeTruthy();
  });

  test('GET /agents/:id with malformed UUID returns 4xx', async ({ request }) => {
    const res = await request.get(`${BASE}/agents/not-a-uuid`);
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });

  // ── UPDATE ────────────────────────────────────────────────────────────────────

  test('PUT /agents/:id updates metadata', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.put(`${BASE}/agents/${agent.agent_id}`, {
      data: { purpose: 'updated purpose' },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
  });

  // ── LIFECYCLE ────────────────────────────────────────────────────────────────

  test('POST /agents/:id/suspend changes status to suspended', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/suspend`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('suspended');

    // Verify via GET
    const get = await request.get(`${BASE}/agents/${agent.agent_id}`);
    expect((await get.json()).status).toBe('suspended');
  });

  test('POST /agents/:id/activate re-activates a suspended agent', async ({ request }) => {
    const agent = await registerAgent(request);
    await request.post(`${BASE}/agents/${agent.agent_id}/suspend`);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/activate`);
    expect(res.status()).toBe(200);
    expect((await res.json()).status).toBe('active');
  });

  test('POST /agents/:id/quarantine changes status to quarantined', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/quarantine`);
    expect(res.status()).toBe(200);
    expect((await res.json()).status).toBe('quarantined');
  });

  test('POST /agents/:id/kill decommissions agent and revokes sessions', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/kill`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.decommissioned).toBe(true);
  });

  test('POST /agents/:id/rotate returns new public_key_pem', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/rotate`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.public_key_pem).toContain('PUBLIC KEY');
    expect(body.rotated).toBe(true);
  });

  // ── STATUS UPDATE ─────────────────────────────────────────────────────────────

  test('PUT /agents/:id/status updates status with reason', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.put(`${BASE}/agents/${agent.agent_id}/status`, {
      data: { status: 'suspended', reason: 'test suspension' },
    });
    expect(res.status()).toBe(200);
    expect((await res.json()).status).toBe('suspended');
  });

  test('PUT /agents/:id/status with invalid status returns 4xx', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.put(`${BASE}/agents/${agent.agent_id}/status`, {
      data: { status: 'invalid_status' },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });
});
