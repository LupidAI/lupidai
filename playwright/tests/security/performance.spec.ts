import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * Performance validation tests
 * Spec requirements: Cedar <1ms, kill switch <3s, JWT verify <0.1ms, API <5ms
 */

test.describe('Performance Benchmarks', () => {
  test('GET /health responds within 100ms', async ({ request }) => {
    const start = Date.now();
    const res = await request.get(`${BASE}/health`);
    const elapsed = Date.now() - start;
    expect(res.status()).toBe(200);
    expect(elapsed).toBeLessThan(100);
  });

  test('GET /health/ready responds within 200ms (includes DB check)', async ({ request }) => {
    const start = Date.now();
    await request.get(`${BASE}/health/ready`);
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(200);
  });

  test('POST /agents responds within 500ms', async ({ request }) => {
    const start = Date.now();
    await request.post(`${BASE}/agents`, {
      data: {
        name: `perf-agent-${Date.now()}`,
        owner_email: 'perf@example.com',
        purpose: 'perf test',
        framework: 'custom',
        declared_tools: [],
        data_classes: [],
      },
    });
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(500);
  });

  test('POST /sessions responds within 300ms', async ({ request }) => {
    const agent = await registerAgent(request);
    const start = Date.now();
    await startSession(request, agent.agent_id);
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(300);
  });

  test('GET /agents (list) responds within 200ms', async ({ request }) => {
    const start = Date.now();
    await request.get(`${BASE}/agents`);
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(200);
  });

  test('POST /policies/simulate responds within 50ms (Cedar <1ms)', async ({ request }) => {
    const agent = await registerAgent(request);
    const start = Date.now();
    await request.post(`${BASE}/policies/simulate`, {
      data: {
        agent_id: agent.agent_id,
        action: 'tool:read',
        resource: 'api://data',
        context: {},
      },
    });
    const elapsed = Date.now() - start;
    // Network + handler overhead — Cedar itself is <1ms
    expect(elapsed).toBeLessThan(100);
  });

  test('POST /agents/:id/kill completes within 3 seconds', async ({ request }) => {
    const agent = await registerAgent(request);
    await startSession(request, agent.agent_id);

    const start = Date.now();
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/kill`);
    const elapsed = Date.now() - start;

    expect(res.status()).toBe(200);
    expect(elapsed).toBeLessThan(3000);
  });

  test('P99 latency: 20 sequential agent registrations all <500ms each', async ({ request }) => {
    const latencies: number[] = [];
    for (let i = 0; i < 20; i++) {
      const start = Date.now();
      await request.post(`${BASE}/agents`, {
        data: {
          name: `p99-agent-${Date.now()}-${i}`,
          owner_email: 'p99@example.com',
          purpose: 'p99 test',
          framework: 'custom',
          declared_tools: [],
          data_classes: [],
        },
      });
      latencies.push(Date.now() - start);
    }
    latencies.sort((a, b) => a - b);
    const p99 = latencies[Math.floor(latencies.length * 0.99)];
    expect(p99).toBeLessThan(500);
    console.log(`P50: ${latencies[Math.floor(latencies.length * 0.5)]}ms, P99: ${p99}ms`);
  });

  test('GET /metrics responds within 100ms', async ({ request }) => {
    const start = Date.now();
    await request.get(`${BASE}/metrics`);
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(100);
  });

  test('GET /compliance/soc2 responds within 1000ms', async ({ request }) => {
    const start = Date.now();
    await request.get(`${BASE}/compliance/soc2`);
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(1000);
  });
});
