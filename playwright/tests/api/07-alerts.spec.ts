import { test, expect } from '@playwright/test';
import { BASE, registerAgent } from '../helpers';

/**
 * Alerts: create, list, acknowledge, DLQ
 * Spec: GET /alerts, POST /alerts, POST /alerts/:id/ack, GET /alerts/dlq
 */

test.describe('Alerts', () => {
  test('GET /alerts returns alert list', async ({ request }) => {
    const res = await request.get(`${BASE}/alerts`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.alerts)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('POST /alerts creates an alert', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/alerts`, {
      data: {
        agent_id: agent.agent_id,
        alert_type: 'test_alert',
        severity: 'warning',
        title: 'Playwright test alert',
        detail: { source: 'playwright' },
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.alert_id).toBeTruthy();
    expect(body.ts).toBeTruthy();
  });

  test('POST /alerts with critical severity is persisted', async ({ request }) => {
    const agent = await registerAgent(request);
    await request.post(`${BASE}/alerts`, {
      data: {
        agent_id: agent.agent_id,
        alert_type: 'critical_test',
        severity: 'critical',
        title: 'Critical Playwright alert',
        detail: {},
      },
    });

    // Verify it appears in list
    const list = await request.get(`${BASE}/alerts?severity=critical&limit=5`);
    expect(list.status()).toBe(200);
    const body = await list.json();
    const found = body.alerts.some((a: { title: string }) => a.title === 'Critical Playwright alert');
    expect(found).toBe(true);
  });

  test('GET /alerts?severity filters alerts', async ({ request }) => {
    const res = await request.get(`${BASE}/alerts?severity=warning`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    for (const alert of body.alerts) {
      expect(alert.severity).toBe('warning');
    }
  });

  test('GET /alerts?agent_id filters by agent', async ({ request }) => {
    const agent = await registerAgent(request);
    await request.post(`${BASE}/alerts`, {
      data: {
        agent_id: agent.agent_id,
        alert_type: 'agent_test',
        severity: 'info',
        title: 'agent filter test',
        detail: {},
      },
    });
    const res = await request.get(`${BASE}/alerts?agent_id=${agent.agent_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.alerts.length).toBeGreaterThan(0);
    for (const alert of body.alerts) {
      expect(alert.agent_id).toBe(agent.agent_id);
    }
  });

  test('POST /alerts/:id/ack acknowledges the alert', async ({ request }) => {
    const agent = await registerAgent(request);
    const created = await request.post(`${BASE}/alerts`, {
      data: {
        agent_id: agent.agent_id,
        alert_type: 'ack_test',
        severity: 'info',
        title: 'ack test',
        detail: {},
      },
    });
    const { alert_id } = await created.json();

    const ack = await request.post(`${BASE}/alerts/${alert_id}/ack`);
    expect(ack.status()).toBe(200);
    const body = await ack.json();
    expect(body.acked).toBe(true);
  });

  test('POST /alerts/:id/ack on unknown id returns 4xx', async ({ request }) => {
    const res = await request.post(`${BASE}/alerts/00000000-0000-0000-0000-000000000000/ack`);
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });

  test('GET /alerts/dlq returns DLQ contents and total', async ({ request }) => {
    const res = await request.get(`${BASE}/alerts/dlq`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.dlq)).toBe(true);
    expect(typeof body.total).toBe('number');
  });
});
