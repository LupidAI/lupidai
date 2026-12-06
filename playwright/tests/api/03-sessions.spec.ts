import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * Session lifecycle: start, get, replay, delete, end
 * Spec: POST /sessions, GET /sessions/:id, DELETE /sessions/:id,
 *       POST /sessions/:id/end, GET /sessions/:id/replay
 */

test.describe('Session Management', () => {
  test('POST /sessions starts a session and returns JWT', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/sessions`, {
      data: { agent_id: agent.agent_id, source_ip: '127.0.0.1' },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.session_id).toBeTruthy();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.jwt).toBeTruthy();
    expect(body.started_at).toBeTruthy();
  });

  test('POST /sessions with unknown agent_id returns 4xx', async ({ request }) => {
    const res = await request.post(`${BASE}/sessions`, {
      data: { agent_id: '00000000-0000-0000-0000-000000000000', source_ip: '127.0.0.1' },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });

  test('POST /sessions with suspended agent returns 403', async ({ request }) => {
    const agent = await registerAgent(request);
    await request.post(`${BASE}/agents/${agent.agent_id}/suspend`);
    const res = await request.post(`${BASE}/sessions`, {
      data: { agent_id: agent.agent_id },
    });
    expect(res.status()).toBe(403);
  });

  test('GET /sessions/:id returns session details', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);
    const res = await request.get(`${BASE}/sessions/${session.session_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.session_id).toBe(session.session_id);
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.status).toBe('active');
    expect(body.started_at).toBeTruthy();
  });

  test('GET /sessions/:id with unknown ID returns 404', async ({ request }) => {
    const res = await request.get(`${BASE}/sessions/00000000-0000-0000-0000-000000000000`);
    expect(res.status()).toBe(404);
  });

  test('DELETE /sessions/:id ends session', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);
    const res = await request.delete(`${BASE}/sessions/${session.session_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.ended).toBe(true);

    // Verify session is now ended
    const get = await request.get(`${BASE}/sessions/${session.session_id}`);
    expect((await get.json()).status).toBe('ended');
  });

  test('POST /sessions/:id/end is backwards-compatible alias', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);
    const res = await request.post(`${BASE}/sessions/${session.session_id}/end`);
    expect(res.status()).toBe(200);
  });

  test('GET /sessions/:id/replay returns audit events', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);
    await request.delete(`${BASE}/sessions/${session.session_id}`);

    const res = await request.get(`${BASE}/sessions/${session.session_id}/replay`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.session_id).toBe(session.session_id);
    expect(Array.isArray(body.events)).toBe(true);
    expect(typeof body.count).toBe('number');
  });

  test('GET /sessions/:id/replay for non-existent session returns error', async ({ request }) => {
    const res = await request.get(`${BASE}/sessions/00000000-0000-0000-0000-000000000000/replay`);
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });

  test('JWT token from session is valid (three dot-separated parts)', async ({ request }) => {
    const agent = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);
    const parts = session.jwt.split('.');
    expect(parts).toHaveLength(3);
    // Header decodes to EdDSA algorithm
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    expect(header.alg).toBe('EdDSA');
  });

  test('Trust level medium produces 30-minute JWT TTL', async ({ request }) => {
    const agent = await registerAgent(request, { trust_level: 'medium' });
    const session = await startSession(request, agent.agent_id);
    const parts = session.jwt.split('.');
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    const ttlMinutes = (claims.exp - claims.iat) / 60;
    expect(ttlMinutes).toBeGreaterThanOrEqual(29);
    expect(ttlMinutes).toBeLessThanOrEqual(31);
  });

  test('High-trust agent gets shorter JWT TTL than low-trust', async ({ request }) => {
    const highAgent = await registerAgent(request, { trust_level: 'high', name: `high-${Date.now()}` });
    const lowAgent = await registerAgent(request, { trust_level: 'low', name: `low-${Date.now()}` });
    const highSess = await startSession(request, highAgent.agent_id);
    const lowSess = await startSession(request, lowAgent.agent_id);

    const highClaims = JSON.parse(Buffer.from(highSess.jwt.split('.')[1], 'base64url').toString());
    const lowClaims = JSON.parse(Buffer.from(lowSess.jwt.split('.')[1], 'base64url').toString());
    expect(highClaims.exp - highClaims.iat).toBeLessThan(lowClaims.exp - lowClaims.iat);
  });
});
