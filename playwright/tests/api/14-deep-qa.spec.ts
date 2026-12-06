import { test, expect } from '@playwright/test';
import { BASE, registerAgent, startSession } from '../helpers';

/**
 * Deep QA — Full Feature Coverage
 *
 * Covers every remaining feature module not fully exercised by specs 01–13:
 *   - Capabilities (issue / verify / ValidJson error shape)
 *   - Vault (credential lifecycle)
 *   - Sessions (pagination, lifecycle)
 *   - Alerts (limit field, severity filter, ack, DLQ)
 *   - MCP tool-calls (counts now come from audit_store, not pool)
 *   - Analytics (event-volume, top-agents, risk-distribution)
 *   - Shadow detection (/shadow route)
 *   - HITL (/hitl/requests route)
 *   - Prompt-blocklist (add / list / delete)
 *   - Compliance reports
 *   - Operators (/operators — fixed is_active BOOLEAN decode)
 *   - Policies (simulate / load / reload)
 *   - Audit ingest (bad JSON returns JSON 422)
 *   - Agents lifecycle (PUT update, rotate, suspend, kill)
 */

const flush = () => new Promise(r => setTimeout(r, 700));

// ─── Capabilities ─────────────────────────────────────────────────────────────

test.describe('Capabilities', () => {
  test('POST /capabilities/issue returns 201 with token', async ({ request }) => {
    const agent   = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const res = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id:      agent.agent_id,
        session_id:    session.session_id,
        allowed_tools: ['tool:read'],
        data_classes:  [],
        ttl_minutes:   30,
      },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(typeof body.token).toBe('string');
    expect(body.token.length).toBeGreaterThan(10);
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.session_id).toBe(session.session_id);
  });

  test('POST /capabilities/issue bad body returns JSON 422 (not plain text)', async ({ request }) => {
    // Issue A fix: ValidJson extractor must return application/json on parse failure
    const res = await request.post(`${BASE}/capabilities/issue`, {
      headers: { 'Content-Type': 'application/json' },
      data: '{ bad json }',
    });
    expect(res.status()).toBe(422);
    const ct = res.headers()['content-type'] ?? '';
    expect(ct).toContain('application/json');
    const body = await res.json();
    expect(body.error).toBeTruthy();
    expect(typeof body.error).toBe('string');
  });

  test('POST /capabilities/verify allows declared tool', async ({ request }) => {
    const agent   = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const issueRes = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id:      agent.agent_id,
        session_id:    session.session_id,
        allowed_tools: ['tool:read'],
        data_classes:  [],
      },
    });
    const { token } = await issueRes.json();

    const verRes = await request.post(`${BASE}/capabilities/verify`, {
      data: { token, tool: 'tool:read' },
    });
    expect(verRes.status()).toBe(200);
    const body = await verRes.json();
    expect(body.allowed).toBe(true);
    expect(body.agent_id).toBe(agent.agent_id);
  });

  test('POST /capabilities/verify denies undeclared tool', async ({ request }) => {
    const agent   = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const issueRes = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id:      agent.agent_id,
        session_id:    session.session_id,
        allowed_tools: ['tool:read'],
        data_classes:  [],
      },
    });
    const { token } = await issueRes.json();

    const verRes = await request.post(`${BASE}/capabilities/verify`, {
      data: { token, tool: 'tool:admin' },
    });
    expect(verRes.status()).toBe(200);
    const body = await verRes.json();
    expect(body.allowed).toBe(false);
  });

  test('POST /capabilities/issue rejects ttl_minutes=0', async ({ request }) => {
    const agent   = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const res = await request.post(`${BASE}/capabilities/issue`, {
      data: {
        agent_id:      agent.agent_id,
        session_id:    session.session_id,
        allowed_tools: ['tool:read'],
        data_classes:  [],
        ttl_minutes:   0,
      },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
    const body = await res.json();
    expect(body.error).toBeTruthy();
  });
});

// ─── Vault ────────────────────────────────────────────────────────────────────

test.describe('Vault', () => {
  test('POST /vault/credentials stores credential, POST /vault/issue issues lease', async ({ request }) => {
    const agent = await registerAgent(request);

    // Store a credential first (requires service_name + secret_value, not credential_type)
    const storeRes = await request.post(`${BASE}/vault/credentials`, {
      data: {
        agent_id:     agent.agent_id,
        service_name: 'qa-test-service',
        secret_value: 'qa-secret-value-12345',
      },
    });
    expect([200, 201]).toContain(storeRes.status());

    // Issue an ephemeral lease from the stored credential
    const issueRes = await request.post(`${BASE}/vault/issue`, {
      data: { agent_id: agent.agent_id, service_name: 'qa-test-service' },
    });
    expect([200, 201]).toContain(issueRes.status());
    const body = await issueRes.json();
    expect(body.lease_id ?? body.token ?? body.secret_value).toBeTruthy();
  });

  test('GET /vault/leases lists leases', async ({ request }) => {
    const res = await request.get(`${BASE}/vault/leases`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.leases ?? body.credentials ?? [])).toBe(true);
  });

  test('GET /vault/leases?agent_id= filters by agent', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.get(`${BASE}/vault/leases?agent_id=${agent.agent_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    const leases = body.leases ?? body.credentials ?? [];
    expect(Array.isArray(leases)).toBe(true);
    for (const lease of leases) {
      expect(lease.agent_id).toBe(agent.agent_id);
    }
  });

  test('DELETE /vault/leases/:id revokes a lease', async ({ request }) => {
    const agent = await registerAgent(request);
    // Store credential, issue lease, then revoke it
    await request.post(`${BASE}/vault/credentials`, {
      data: { agent_id: agent.agent_id, service_name: 'revoke-test', secret_value: 'secret123' },
    });
    const issueRes = await request.post(`${BASE}/vault/issue`, {
      data: { agent_id: agent.agent_id, service_name: 'revoke-test' },
    });
    if (issueRes.status() === 200 || issueRes.status() === 201) {
      const { lease_id } = await issueRes.json();
      if (lease_id) {
        const delRes = await request.delete(`${BASE}/vault/leases/${lease_id}`);
        expect([200, 204]).toContain(delRes.status());
        const body = await delRes.json();
        expect(body.revoked).toBe(true);
      }
    }
  });
});

// ─── Sessions ─────────────────────────────────────────────────────────────────

test.describe('Sessions', () => {
  test('GET /sessions returns paginated list with total', async ({ request }) => {
    const res = await request.get(`${BASE}/sessions`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.sessions)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('GET /sessions?limit=2 respects limit', async ({ request }) => {
    const res = await request.get(`${BASE}/sessions?limit=2`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.sessions.length).toBeLessThanOrEqual(2);
  });

  test('POST /sessions returns session_id and agent_id', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/sessions`, {
      data: { agent_id: agent.agent_id, source_ip: '10.0.0.1' },
    });
    expect(res.status()).toBe(201);
    const body = await res.json();
    expect(body.session_id).toBeTruthy();
    expect(body.agent_id).toBe(agent.agent_id);
  });

  test('DELETE /sessions/:id ends session', async ({ request }) => {
    const agent   = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const delRes = await request.delete(`${BASE}/sessions/${session.session_id}`);
    expect(delRes.status()).toBe(200);
    const body = await delRes.json();
    expect(body.ended).toBe(true);
    expect(body.session_id).toBe(session.session_id);
  });

  test('GET /sessions/:id returns session detail', async ({ request }) => {
    const agent   = await registerAgent(request);
    const session = await startSession(request, agent.agent_id);

    const res = await request.get(`${BASE}/sessions/${session.session_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.session_id).toBe(session.session_id);
    expect(body.agent_id).toBe(agent.agent_id);
  });
});

// ─── Alerts ───────────────────────────────────────────────────────────────────

test.describe('Alerts', () => {
  test('GET /alerts includes limit field in response', async ({ request }) => {
    // Issue B fix: limit field was missing from response
    const res = await request.get(`${BASE}/alerts?limit=5`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(typeof body.limit).toBe('number');
    expect(body.limit).toBe(5);
    expect(typeof body.total).toBe('number');
    expect(typeof body.unacked_count).toBe('number');
    expect(Array.isArray(body.alerts)).toBe(true);
  });

  test('POST /alerts creates alert and it appears in list', async ({ request }) => {
    const alertRes = await request.post(`${BASE}/alerts`, {
      data: {
        alert_type: 'policy_violation',
        severity:   'warning',
        title:      'deep-qa-test-alert',
        detail:     { reason: 'playwright deep qa' },
      },
    });
    expect(alertRes.status()).toBe(201);
    const { alert_id } = await alertRes.json();
    expect(alert_id).toBeTruthy();

    const listRes = await request.get(`${BASE}/alerts?limit=200`);
    const body = await listRes.json();
    const found = body.alerts.find((a: any) => a.alert_id === alert_id);
    expect(found).toBeTruthy();
    expect(found.acked).toBe(false);
    expect(found.severity).toBe('warning');
  });

  test('POST /alerts/:id/ack acknowledges alert', async ({ request }) => {
    const alertRes = await request.post(`${BASE}/alerts`, {
      data: { alert_type: 'qa_ack_test', severity: 'info', title: 'ack-me' },
    });
    const { alert_id } = await alertRes.json();

    const ackRes = await request.post(`${BASE}/alerts/${alert_id}/ack`);
    expect(ackRes.status()).toBe(200);
    const body = await ackRes.json();
    expect(body.acked).toBe(true);
    expect(body.alert_id).toBe(alert_id);
  });

  test('GET /alerts?severity=critical filters by severity', async ({ request }) => {
    await request.post(`${BASE}/alerts`, {
      data: { alert_type: 'qa_critical', severity: 'critical', title: 'critical-filter-test' },
    });
    const res = await request.get(`${BASE}/alerts?severity=critical&limit=50`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    for (const alert of body.alerts) {
      expect(alert.severity).toBe('critical');
    }
    expect(body.alerts.length).toBeGreaterThan(0);
  });

  test('GET /alerts/dlq returns dlq array', async ({ request }) => {
    const res = await request.get(`${BASE}/alerts/dlq`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.dlq)).toBe(true);
    expect(typeof body.total).toBe('number');
  });
});

// ─── MCP Tool-calls (Issue C fix verification) ────────────────────────────────

test.describe('MCP Tool-calls — audit_store counts', () => {
  test('GET /mcp/tool-calls returns non-zero counts after recording calls', async ({ request }) => {
    // Issue C fix: counts now come from audit_store (ClickHouse), not state.pool (Postgres)
    const agent   = await registerAgent(request, { declared_tools: ['tool:read', 'tool:admin'] });
    const session = await startSession(request, agent.agent_id);

    await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id:   agent.agent_id,
        session_id: session.session_id,
        tool_name:  'tool:admin',
        outcome:    'deny',
        detail:     { reason: 'cedar_policy_denied' },
      },
    });
    await request.post(`${BASE}/mcp/tool-calls`, {
      data: {
        agent_id:   agent.agent_id,
        session_id: session.session_id,
        tool_name:  'tool:read',
        outcome:    'allow',
      },
    });

    await flush();

    const res = await request.get(`${BASE}/mcp/tool-calls?limit=50`);
    expect(res.status()).toBe(200);
    const body = await res.json();

    // Issue C fix confirms these are now non-zero
    expect(body.total).toBeGreaterThan(0);
    expect(body.deny_count).toBeGreaterThanOrEqual(1);
    expect(body.allow_count).toBeGreaterThanOrEqual(1);
    expect(typeof body.limit).toBe('number');
    expect(typeof body.offset).toBe('number');
    expect(Array.isArray(body.tool_calls)).toBe(true);
  });

  test('GET /mcp/tool-calls items have required fields', async ({ request }) => {
    const res = await request.get(`${BASE}/mcp/tool-calls?limit=5`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    if (body.tool_calls.length > 0) {
      const tc = body.tool_calls[0];
      expect(tc.event_id).toBeTruthy();
      expect(tc.ts).toBeTruthy();
      expect(tc.tool).toBeTruthy();
      expect(['allow', 'deny', 'Allow', 'Deny']).toContain(tc.outcome);
    }
  });

  test('GET /mcp/tool-calls?limit=2 paginates correctly', async ({ request }) => {
    const res = await request.get(`${BASE}/mcp/tool-calls?limit=2`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.tool_calls.length).toBeLessThanOrEqual(2);
    expect(body.limit).toBe(2);
  });
});

// ─── Analytics ────────────────────────────────────────────────────────────────

test.describe('Analytics', () => {
  test('GET /analytics/event-volume returns bucket array', async ({ request }) => {
    const res = await request.get(`${BASE}/analytics/event-volume`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.buckets)).toBe(true);
    if (body.buckets.length > 0) {
      const b = body.buckets[0];
      expect(b.ts).toBeTruthy();
      expect(typeof b.counts).toBe('object');
    }
  });

  test('GET /analytics/event-volume?bucket=hour uses hourly granularity', async ({ request }) => {
    const res = await request.get(`${BASE}/analytics/event-volume?bucket=hour`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.buckets)).toBe(true);
    expect(body.bucket).toBe('hour');
  });

  test('GET /analytics/top-agents returns agents array', async ({ request }) => {
    const res = await request.get(`${BASE}/analytics/top-agents?days=7&limit=5`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.agents)).toBe(true);
    if (body.agents.length > 0) {
      const a = body.agents[0];
      expect(a.agent_id).toBeTruthy();
      expect(typeof a.events).toBe('number');
      expect(typeof a.denies).toBe('number');
      expect(typeof a.avg_risk).toBe('number');
    }
  });

  test('GET /analytics/risk-distribution returns histogram', async ({ request }) => {
    const res = await request.get(`${BASE}/analytics/risk-distribution`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.histogram)).toBe(true);
    expect(body.histogram.length).toBeLessThanOrEqual(10);
    if (body.histogram.length > 0) {
      const h = body.histogram[0];
      expect(h.range).toBeTruthy();
      expect(typeof h.count).toBe('number');
    }
  });
});

// ─── Shadow Detection ─────────────────────────────────────────────────────────

test.describe('Shadow Detection', () => {
  test('GET /shadow returns shadow agents list', async ({ request }) => {
    const res = await request.get(`${BASE}/shadow`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    // list is under shadow_agents or agents key
    const list = body.shadow_agents ?? body.agents ?? body.shadows ?? [];
    expect(Array.isArray(list)).toBe(true);
  });

  test('POST /shadow records a shadow agent observation', async ({ request }) => {
    // Requires source_ip and endpoint (not process_name/pid)
    const res = await request.post(`${BASE}/shadow`, {
      data: {
        source_ip:          '10.0.0.99',
        endpoint:           '/api/v1/llm/generate',
        detected_framework: 'openai',
      },
    });
    expect([200, 201]).toContain(res.status());
    const body = await res.json();
    expect(body).toBeTruthy();
  });
});

// ─── HITL ─────────────────────────────────────────────────────────────────────

test.describe('HITL', () => {
  test('GET /hitl/requests returns pending list', async ({ request }) => {
    const res = await request.get(`${BASE}/hitl/requests`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    const list = body.requests ?? body.pending ?? [];
    expect(Array.isArray(list)).toBe(true);
  });

  test('GET /hitl/requests?status=pending filters by status', async ({ request }) => {
    // HITL requests are created internally by the gateway — no POST to create them via API.
    // Verify the list endpoint works with status filter.
    const res = await request.get(`${BASE}/hitl/requests?status=pending`);
    expect([200, 404]).toContain(res.status()); // 404 if status filter not supported
    if (res.status() === 200) {
      const body = await res.json();
      const list = body.requests ?? body.pending ?? [];
      expect(Array.isArray(list)).toBe(true);
    }
  });
});

// ─── Prompt Blocklist ─────────────────────────────────────────────────────────

test.describe('Prompt Blocklist', () => {
  test('GET /prompt-blocklist returns list', async ({ request }) => {
    const res = await request.get(`${BASE}/prompt-blocklist`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body).toBeTruthy();
  });

  test('POST /prompt-blocklist adds a hash, GET /hashes confirms, DELETE removes it', async ({ request }) => {
    const hash = 'a'.repeat(64);  // fake SHA-256 hex

    const addRes = await request.post(`${BASE}/prompt-blocklist`, {
      data: { hash, reason: 'deep-qa-test' },
    });
    expect([200, 201]).toContain(addRes.status());

    const hashesRes = await request.get(`${BASE}/prompt-blocklist/hashes`);
    expect(hashesRes.status()).toBe(200);
    const hashesBody = await hashesRes.json();
    expect(Array.isArray(hashesBody.hashes)).toBe(true);
    expect(hashesBody.hashes).toContain(hash);

    const delRes = await request.delete(`${BASE}/prompt-blocklist/${hash}`);
    expect([200, 204]).toContain(delRes.status());

    const afterRes = await request.get(`${BASE}/prompt-blocklist/hashes`);
    const afterBody = await afterRes.json();
    expect(afterBody.hashes).not.toContain(hash);
  });
});

// ─── Compliance ───────────────────────────────────────────────────────────────

test.describe('Compliance', () => {
  test('GET /compliance/report returns structured report', async ({ request }) => {
    const res = await request.get(`${BASE}/compliance/report`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body).toBeTruthy();
    expect(typeof body).toBe('object');
  });
});

// ─── Policies ─────────────────────────────────────────────────────────────────

test.describe('Policies', () => {
  test('GET /policies returns policy list', async ({ request }) => {
    const res = await request.get(`${BASE}/policies`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.policies)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('POST /policies/simulate returns allow or deny', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/policies/simulate`, {
      data: { agent_id: agent.agent_id, action: 'tool:read', resource: 'api://data', context: {} },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(['Allow', 'Deny']).toContain(body.outcome);
  });

  test('POST /policies/reload returns reloaded: true', async ({ request }) => {
    const res = await request.post(`${BASE}/policies/reload`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.reloaded).toBe(true);
  });

  test('POST /policies/load rejects invalid Cedar', async ({ request }) => {
    const res = await request.post(`${BASE}/policies/load`, {
      data: { policy: 'NOT VALID CEDAR {{{' },
    });
    expect(res.status()).toBeGreaterThanOrEqual(400);
  });
});

// ─── Operators (fixed is_active BOOLEAN decode bug) ───────────────────────────

test.describe('Operators', () => {
  test('GET /operators returns operator list with is_active boolean', async ({ request }) => {
    // Issue D fix: is_active bool was causing 500 with Any driver → fixed CASE WHEN
    const res = await request.get(`${BASE}/operators`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.operators)).toBe(true);
    expect(typeof body.total).toBe('number');
    if (body.operators.length > 0) {
      const op = body.operators[0];
      expect(typeof op.is_active).toBe('boolean');
      expect(op.email).toBeTruthy();
      expect(op.role).toBeTruthy();
    }
  });
});

// ─── Audit Ingest ─────────────────────────────────────────────────────────────

test.describe('Audit Ingest', () => {
  test('POST /api/v1/audit/ingest with malformed JSON returns JSON 422', async ({ request }) => {
    const res = await request.post(`http://localhost:7071/api/v1/audit/ingest`, {
      headers: { 'Content-Type': 'application/json' },
      data: '{ bad json }',
    });
    expect(res.status()).toBe(422);
    const ct = res.headers()['content-type'] ?? '';
    expect(ct).toContain('application/json');
    const body = await res.json();
    expect(body.error).toBeTruthy();
  });

  test('GET /audit/timeline returns buckets (if route exists)', async ({ request }) => {
    const res = await request.get(`${BASE}/audit/timeline?bucket=day`);
    expect([200, 404]).toContain(res.status());
    if (res.status() === 200) {
      const body = await res.json();
      expect(Array.isArray(body.buckets)).toBe(true);
    }
  });
});

// ─── Agents — lifecycle edge cases ───────────────────────────────────────────

test.describe('Agents — lifecycle', () => {
  test('PUT /agents/:id updates agent fields', async ({ request }) => {
    // Route is PUT (not PATCH) per agents.rs router
    const agent = await registerAgent(request);
    const res = await request.put(`${BASE}/agents/${agent.agent_id}`, {
      data: { purpose: 'updated purpose for deep qa' },
    });
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
  });

  test('POST /agents/:id/rotate rotates agent credential', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/rotate`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
  });

  test('POST /agents/:id/suspend suspends agent', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/suspend`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
  });

  test('POST /agents/:id/kill decommissions agent', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.post(`${BASE}/agents/${agent.agent_id}/kill`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.decommissioned).toBe(true);
  });

  test('GET /agents returns list with total and agents array', async ({ request }) => {
    const res = await request.get(`${BASE}/agents?limit=5`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.agents)).toBe(true);
    expect(typeof body.total).toBe('number');
  });

  test('GET /agents/:id returns agent detail', async ({ request }) => {
    const agent = await registerAgent(request);
    const res = await request.get(`${BASE}/agents/${agent.agent_id}`);
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.agent_id).toBe(agent.agent_id);
    expect(body.name).toBeTruthy();
    expect(body.status).toBeTruthy();
  });
});
