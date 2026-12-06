import { APIRequestContext, expect } from '@playwright/test';

export const BASE = process.env.BASE_URL ?? 'http://localhost:7071';

export interface RegisteredAgent {
  agent_id: string;
  name: string;
  public_key_pem: string;
  session_jwt?: string;
}

export interface SessionResult {
  session_id: string;
  agent_id: string;
  jwt: string;
}

/**
 * Register a new test agent. Returns { agent_id, public_key_pem, session_jwt }.
 */
export async function registerAgent(
  request: APIRequestContext,
  overrides: Record<string, unknown> = {}
): Promise<RegisteredAgent> {
  const body = {
    name: `test-agent-${Date.now()}-${Math.floor(Math.random() * 1e6)}`,
    owner_email: 'qa@example.com',
    owner_team: 'qa',
    purpose: 'playwright test agent',
    framework: 'custom',
    declared_tools: ['tool.read', 'tool.write'],
    data_classes: ['PII'],
    trust_level: 'medium',
    ...overrides,
  };

  const res = await request.post(`${BASE}/agents`, { data: body });
  expect(res.status()).toBe(201);
  const json = await res.json();
  expect(json.agent_id).toBeTruthy();
  return {
    agent_id: json.agent_id,
    name: body.name as string,
    public_key_pem: json.public_key_pem,
    session_jwt: json.session_jwt,
  };
}

/**
 * Start a session for the given agent. Returns { session_id, jwt }.
 */
export async function startSession(
  request: APIRequestContext,
  agentId: string
): Promise<SessionResult> {
  const res = await request.post(`${BASE}/sessions`, {
    data: { agent_id: agentId, source_ip: '127.0.0.1' },
  });
  expect(res.status()).toBe(201);
  const json = await res.json();
  expect(json.session_id).toBeTruthy();
  return {
    session_id: json.session_id,
    agent_id: agentId,
    jwt: json.jwt,
  };
}

/**
 * Assert that a response body matches expected JSON shape (partial match).
 */
export async function expectJsonShape(
  res: Awaited<ReturnType<APIRequestContext['get']>>,
  shape: Record<string, unknown>
): Promise<void> {
  const json = await res.json();
  for (const [key, value] of Object.entries(shape)) {
    if (value !== undefined) {
      expect(json[key]).toBeDefined();
    }
  }
}

/**
 * Poll until predicate returns true, or timeout (ms).
 */
export async function waitFor(
  fn: () => Promise<boolean>,
  timeout = 5000,
  interval = 200
): Promise<void> {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, interval));
  }
  throw new Error('waitFor timed out');
}
