import { test, expect } from '@playwright/test';
import { BASE } from '../helpers';

/**
 * Human-in-the-Loop approval requests
 * Spec: GET /hitl/requests, GET /hitl/requests/:id, POST /hitl/requests/:id/decide
 */

test.describe('HITL Approvals', () => {
  test('GET /hitl/requests returns pending list', async ({ request }) => {
    const res = await request.get(`${BASE}/hitl/requests`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.requests)).toBe(true);
    expect(typeof body.count).toBe('number');
    expect(body.requests.length).toBe(body.count);
  });

  test('GET /hitl/requests/:id with unknown ID returns 4xx', async ({ request }) => {
    const res = await request.get(`${BASE}/hitl/requests/nonexistent-id`);
    expect(res.status()).toBeGreaterThanOrEqual(400);
    const body = await res.json();
    expect(body.error).toBeTruthy();
  });

  test('POST /hitl/requests/:id/decide with unknown ID returns 4xx', async ({ request }) => {
    const res = await request.post(`${BASE}/hitl/requests/nonexistent-id/decide`, {
      data: { approved: true, decided_by: 'qa@example.com', reason: 'test' },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });

  test('POST /hitl/requests/:id/decide requires decided_by field', async ({ request }) => {
    const res = await request.post(`${BASE}/hitl/requests/some-id/decide`, {
      data: { approved: true },  // missing decided_by
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });
});
