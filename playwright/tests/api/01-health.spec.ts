import { test, expect } from '@playwright/test';
import { BASE } from '../helpers';

/**
 * Health & readiness endpoints
 * Spec: GET /health, GET /health/live, GET /health/ready
 */

test.describe('Health Endpoints', () => {
  test('GET /health returns 200 with status ok', async ({ request }) => {
    const res = await request.get(`${BASE}/health`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('ok');
    expect(body.service).toBe('agentum-api');
    expect(body.version).toBeTruthy();
  });

  test('GET /health/live returns 200 with alive status', async ({ request }) => {
    const res = await request.get(`${BASE}/health/live`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('alive');
  });

  test('GET /health/ready returns 200 with ready status and checks', async ({ request }) => {
    const res = await request.get(`${BASE}/health/ready`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('ready');
    expect(body.checks).toBeDefined();
    expect(body.checks.database).toBe('ok');
    expect(typeof body.checks.blocklist_entries).toBe('number');
  });

  test('GET /metrics returns Prometheus text format', async ({ request }) => {
    const res = await request.get(`${BASE}/metrics`);
    expect(res.status()).toBe(200);
    const ct = res.headers()['content-type'];
    expect(ct).toContain('text/plain');
  });
});
