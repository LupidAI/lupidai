import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * Audit log: query, per-agent query, prune
 * Spec: GET /audit, GET /audit/:agent_id, POST /audit/prune
 */

test.describe('Audit Log', () => {
  test('GET /audit returns event list', async ({ request }) => {
    const res = await request.get(`${BASE}/audit`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.events)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('GET /audit?limit=5 respects limit', async ({ request }) => {
    const res = await request.get(`${BASE}/audit?limit=5`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.events.length).toBeLessThanOrEqual(5);
  });

  test('GET /audit?event_type=agent_registered filters by type', async ({ request }) => {
    const res = await request.get(`${BASE}/audit?event_type=agent_registered&limit=50`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    for (const ev of body.events) {
      expect(ev.event_type).toBe('agent_registered');
    }
  });

  test('GET /audit?agent_id=... filters by agent', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.get(`${BASE}/audit?agent_id=${agent.agent_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.events)).toBe(true);
    // All returned events must belong to this agent or be null
    for (const ev of body.events) {
      expect([agent.agent_id, null]).toContain(ev.agent_id);
    }
  });

  test('GET /audit/:agent_id returns per-agent events', async ({ request }) => {
    const agent = await registerAgent(request);
    // Trigger some events via session start/end
    const session = await startSession(request, agent.agent_id);
    await request.delete(`${BASE}/sessions/${session.session_id}`);

    const res = await request.get(`${BASE}/audit/${agent.agent_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(Array.isArray(body.events)).toBe(true);
  });

  test('GET /audit/:agent_id?limit=2 respects limit', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.get(`${BASE}/audit/${agent.agent_id}?limit=2`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.events.length).toBeLessThanOrEqual(2);
  });

  test('Audit events have required fields', async ({ request }) => {
    const res = await request.get(`${BASE}/audit?limit=1`);
    const body = await res.json();
    if (body.events.length > 0) {
      const ev = body.events[0];
      expect(ev.event_id).toBeTruthy();
      expect(ev.event_type).toBeTruthy();
      expect(ev.ts).toBeTruthy();
      expect(typeof ev.risk_score).toBe('number');
    }
  });

  test('POST /audit/prune returns pruned count', async ({ request }) => {
    const res = await request.post(`${BASE}/audit/prune?days=365`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(typeof body.pruned).toBe('number');
    expect(body.older_than_days).toBe(365);
  });

  test('POST /audit/prune with default 90 days', async ({ request }) => {
    const res = await request.post(`${BASE}/audit/prune`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.older_than_days).toBe(90);
  });
});
