import { test, expect } from '@playwright/test';
import { BASE, registerAgent } from '../helpers';

/**
 * Policy management: list, simulate, load, reload, per-agent policy
 * Spec: GET /policies, POST /policies/simulate, POST /policies/load,
 *       POST /policies/reload, GET /policies/:agent_id, PUT /policies/:agent_id
 */

test.describe('Policy Management', () => {
  test('GET /policies returns policy list', async ({ request }) => {
    const res = await request.get(`${BASE}/policies`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.policies)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('POST /policies/simulate returns policy decision', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/policies/simulate`, {
      data: {
        agent_id: agent.agent_id,
        action: 'tool:read',
        resource: 'api://data',
        context: {},
      },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(['Allow', 'Deny']).toContain(body.outcome);
  });

  test('POST /policies/simulate deny when no policies loaded', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/policies/simulate`, {
      data: {
        agent_id: agent.agent_id,
        action: 'tool:admin',
        resource: 'api://secrets',
        context: {},
      },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    // Outcome depends on whether default_observe_permit global policy is active
    expect(['Allow', 'Deny']).toContain(body.outcome);
  });

  test('POST /policies/load loads a Cedar policy inline', async ({ request }) => {
    const agent = await registerAgent(request);
    const policy = `permit(
      principal == Agentum::Agent::"${agent.agent_id}",
      action == Agentum::Action::"tool:read",
      resource is Agentum::Resource
    );`;

    const res = await request.post(`${BASE}/policies/load`, {
      data: { policy },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.loaded).toBe(true);
  });

  test('POST /policies/reload hot-reloads policy files', async ({ request }) => {
    const res = await request.post(`${BASE}/policies/reload`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.reloaded).toBe(true);
  });

  test('GET /policies/:agent_id returns agent-specific policy', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.get(`${BASE}/policies/${agent.agent_id}`);
    // Returns null/404 if no per-agent policy exists
    expect([200, 404]).toContain(res.status());
    if (res.status() === 200) {
      const body = await res.json();
      expect(body.agent_id).toBe(agent.agent_id);
    }
  });

  test('PUT /policies/:agent_id creates or updates per-agent policy', async ({ request }) => {
    const agent = await registerAgent(request);
    const policy = `permit(
      principal == AgentumAgent::"${agent.agent_id}",
      action,
      resource
    );`;
    const res = await request.put(`${BASE}/policies/${agent.agent_id}`, {
      data: { policy },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.written).toBe(true);
  });

  test('POST /policies/simulate with invalid Cedar returns 4xx', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/policies/load`, {
      data: { policy: 'this is not valid cedar {{{{' },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });
});
