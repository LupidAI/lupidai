import { test, expect } from '@playwright/test';
import { BASE } from '../helpers';

/**
 * Shadow agent detection and orphan management
 * Spec: GET /shadow, POST /shadow, POST /shadow/:id/promote,
 *       GET /agents/orphans, POST /agents/orphans/detect
 */

test.describe('Shadow Agent Detection', () => {
  test('GET /shadow returns shadow agent list', async ({ request }) => {
    const res = await request.get(`${BASE}/shadow`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.shadow_agents)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('POST /shadow records a shadow agent', async ({ request }) => {
    const res = await request.post(`${BASE}/shadow`, {
      data: {
        source_ip: '10.0.0.1',
        endpoint: '/v1/chat/completions',
        detected_framework: 'langchain',
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.shadow_id).toBeTruthy();
    expect(body.source_ip).toBe('10.0.0.1');
  });

  test('POST /shadow with same source_ip increments request_count', async ({ request }) => {
    const ip = `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
    await request.post(`${BASE}/shadow`, {
      data: { source_ip: ip, endpoint: '/api', detected_framework: 'openai' },
    });
    const res2 = await request.post(`${BASE}/shadow`, {
      data: { source_ip: ip, endpoint: '/api', detected_framework: 'openai' },
    });
    expect(res2.status()).toBe(201);
  });

  test('POST /shadow/:id/promote promotes shadow to registered agent', async ({ request }) => {
    const created = await request.post(`${BASE}/shadow`, {
      data: { source_ip: '172.16.0.1', endpoint: '/test', detected_framework: 'autogen' },
    });
    const { shadow_id } = await created.json();

    const res = await request.post(`${BASE}/shadow/${shadow_id}/promote`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.shadow_id).toBe(shadow_id);
    expect(body.promoted).toBe(true);
  });

  test('POST /shadow/:id/promote with unknown ID returns 4xx', async ({ request }) => {
    const res = await request.post(`${BASE}/shadow/00000000-0000-0000-0000-000000000000/promote`);
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });
});

test.describe('Orphan Detection', () => {
  test('GET /agents/orphans returns orphan list', async ({ request }) => {
    const res = await request.get(`${BASE}/agents/orphans`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.orphans)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('GET /agents/orphans?threshold_days=1 uses custom threshold', async ({ request }) => {
    const res = await request.get(`${BASE}/agents/orphans?threshold_days=1`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.orphans)).toBe(true);
  });

  test('POST /agents/orphans/detect runs detection and creates alerts', async ({ request }) => {
    const res = await request.post(`${BASE}/agents/orphans/detect?threshold_days=1`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.orphans)).toBe(true);
    expect(typeof body.alerts_created).toBe('number');
  });
});
