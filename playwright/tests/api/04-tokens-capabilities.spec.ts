import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * Capability token issuance, verification, elevation, delegation
 * Spec: POST /tokens, POST /tokens/elevate,
 *       POST /capabilities/issue, POST /capabilities/verify,
 *       POST /agents/:id/delegate, GET /agents/:id/delegate/verify
 */

test.describe('Tokens & Capabilities', () => {
  test('POST /tokens issues capability token', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const res = await request.post(`${BASE}/tokens`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        allowed_tools: ['tool.read'],
        data_classes: ['PII'],
        ttl_minutes: 15,
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.token).toBeTruthy();
    expect(body.agent_id).toBe(agent.agent_id);
  });

  test('POST /tokens/elevate elevates an existing token', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const issued = await request.post(`${BASE}/tokens`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        allowed_tools: ['tool.read'],
        data_classes: [],
        ttl_minutes: 30,
      },
    });
    const { token } = await issued.json();

    const res = await request.post(`${BASE}/tokens/elevate`, {
      data: { token, additional_tools: ['tool.write'], ttl_minutes: 30 },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.token).toBeTruthy();
    expect(body.elevated).toBe(true);
  });

  test('POST /capabilities/issue returns scoped capability token', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const res = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        allowed_tools: ['tool.read', 'tool.write'],
        data_classes: ['PII'],
        ttl_minutes: 60,
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.token).toBeTruthy();
  });

  test('POST /capabilities/verify validates an allowed tool', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const issued = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        allowed_tools: ['tool.read'],
        data_classes: [],
        ttl_minutes: 60,
      },
    });
    const { token } = await issued.json();

    const res = await request.post(`${BASE}/capabilities/verify`, {
      data: { token, tool: 'tool.read' },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.allowed).toBe(true);
  });

  test('POST /capabilities/verify rejects disallowed tool', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const issued = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id: agent.agent_id,
        session_id: session.session_id,
        allowed_tools: ['tool.read'],
        data_classes: [],
        ttl_minutes: 60,
      },
    });
    const { token } = await issued.json();

    const res = await request.post(`${BASE}/capabilities/verify`, {
      data: { token, tool: 'tool.delete' },   // not in allowed_tools
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.allowed).toBe(false);
  });

  test('POST /capabilities/verify with invalid token returns error', async ({ request }) => {
    const res = await request.post(`${BASE}/capabilities/verify`, {
      data: { token: 'totally.invalid.token', tool: 'tool.read' },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });
});

test.describe('Agent Delegation', () => {
  test('POST /agents/:id/delegate issues a delegation token', async ({ request }) => {
    const delegator = await registerAgent(request, { name: `delegator-${Date.now()}` });
    const delegate = await registerAgent(request, { name: `delegate-${Date.now()}` });

    const res = await request.post(`${BASE}/agents/${delegator.agent_id}/delegate`, {
      data: {
        delegate_id: delegate.agent_id,
        scopes: ['tool.read'],
        ttl_seconds: 300,
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.delegation_token).toBeTruthy();
    expect(body.delegator).toBe(delegator.agent_id);
    expect(body.delegate).toBe(delegate.agent_id);
    expect(body.depth).toBe(1);
    expect(body.expires_at).toBeTruthy();
  });

  test('GET /agents/:id/delegate/verify validates delegation token', async ({ request }) => {
    const delegator = await registerAgent(request, { name: `del-v-${Date.now()}` });
    const delegate = await registerAgent(request, { name: `dlg-v-${Date.now()}` });

    const issued = await request.post(`${BASE}/agents/${delegator.agent_id}/delegate`, {
      data: { delegate_id: delegate.agent_id, scopes: ['tool.read'], ttl_seconds: 300 },
    });
    const { delegation_token } = await issued.json();

    const res = await request.get(
      `${BASE}/agents/${delegator.agent_id}/delegate/verify?token=${encodeURIComponent(delegation_token)}`
    );
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.valid).toBe(true);
    expect(body.claims).toBeDefined();
    expect(body.claims.depth).toBe(1);
  });

  test('Delegation depth is enforced (depth > max returns error)', async ({ request }) => {
    const a = await registerAgent(request, { name: `depth-a-${Date.now()}` });
    const b = await registerAgent(request, { name: `depth-b-${Date.now()}` });
    const c = await registerAgent(request, { name: `depth-c-${Date.now()}` });
    const d = await registerAgent(request, { name: `depth-d-${Date.now()}` });

    // Issue chain: a→b (depth=1), b→c (depth=2), c→d (depth=3)
    // depth=4 should be rejected
    const ab = await request.post(`${BASE}/agents/${a.agent_id}/delegate`, {
      data: { delegate_id: b.agent_id, scopes: ['tool.read'], ttl_seconds: 300 },
    });
    expect(ab.status()).toBe(201);

    const bc = await request.post(`${BASE}/agents/${b.agent_id}/delegate`, {
      data: { delegate_id: c.agent_id, scopes: ['tool.read'], ttl_seconds: 300 },
    });
    expect(bc.status()).toBe(201);

    const cd = await request.post(`${BASE}/agents/${c.agent_id}/delegate`, {
      data: { delegate_id: d.agent_id, scopes: ['tool.read'], ttl_seconds: 300 },
    });
    expect(cd.status()).toBe(201);

    // depth 4 — should be rejected
    const de = await registerAgent(request, { name: `depth-e-${Date.now()}` });
    const fail = await request.post(`${BASE}/agents/${d.agent_id}/delegate`, {
      data: { delegate_id: de.agent_id, scopes: ['tool.read'], ttl_seconds: 300, current_depth: 3 },
    });
    expect(fail.status()).toBeGreaterThanOrEqual(400);
  });
});
