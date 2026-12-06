import { test, expect } from '@playwright/test';
import * as crypto from 'crypto';
import { BASE } from '../helpers';

/**
 * Regression for the launcher/device enrollment auth bug where
 * `verify_enroll_api_key` only consulted YAML-configured keys and rejected
 * any API key minted at runtime via `POST /admin/api-keys`. The fix trusts
 * the middleware-attached OperatorIdentity when an admin/operator key was
 * already validated there, and falls back to the body field otherwise.
 *
 * This test exercises the DB-backed path end-to-end: superadmin mints a key,
 * then uses it to enroll a launcher. A pre-fix backend would return 403
 * "invalid api_key"; the fix returns 201 with a session JWT + proxy token.
 */

function superadminHeader(): string {
  const secretHex = process.env.OPERATOR_SECRET_HEX
    ?? process.env.AGENTUM_OPERATOR_SECRET_HEX;
  if (!secretHex) {
    throw new Error('OPERATOR_SECRET_HEX (or AGENTUM_OPERATOR_SECRET_HEX) must be set');
  }
  const secret = Buffer.from(secretHex, 'hex');
  const window = Math.floor(Date.now() / 1000 / 300);
  const tenantId = process.env.TENANT_ID ?? '00000000-0000-0000-0000-000000000001';
  const payload = `superadmin@agentum.local|superadmin|${tenantId}|${window}`;
  const hmac = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}.${hmac}`;
}

test.describe('Launcher enrollment — DB-backed API key', () => {
  test('dashboard-minted key can enroll a launcher', async ({ request }) => {
    // Mint a new API key via the admin endpoint (requires superadmin).
    const mint = await request.post(`${BASE}/admin/api-keys`, {
      headers: { 'X-Agentum-Operator': superadminHeader() },
      data: { email: `launcher-e2e-${Date.now()}@agentum.local`, role: 'admin' },
    });
    expect(mint.status()).toBe(201);
    const { plaintext_key } = await mint.json();
    expect(plaintext_key).toMatch(/^ak_/);

    // Use the minted key to enroll. The body still carries api_key for legacy
    // callers; the middleware-attached identity is what the fix relies on.
    const enroll = await request.post(`${BASE}/api/v1/launcher/enroll`, {
      headers: { 'X-API-Key': plaintext_key },
      data: {
        api_key: plaintext_key,
        name: `e2e-launcher-${Date.now()}`,
        purpose: 'regression test for DB-backed enrollment',
        machine_hostname: 'test-host',
        platform: 'linux-x86_64',
        launcher_version: 'test',
        deployment_mode: 'launcher-linux-netns',
      },
    });
    expect(enroll.status()).toBe(201);
    const body = await enroll.json();
    expect(body.agent_id).toBeTruthy();
    expect(body.session_id).toBeTruthy();
    expect(body.session_jwt).toBeTruthy();
    expect(body.proxy_token).toBeTruthy();
  });

  test('enrollment rejects an unknown api_key', async ({ playwright }) => {
    // Bypass the global extraHTTPHeaders (which would inject a valid HMAC
    // and authenticate the request through the middleware regardless of
    // the body's api_key). Using a fresh APIRequestContext with only the
    // bogus key lets the middleware fail auth, which is what we're testing.
    const isolated = await playwright.request.newContext({
      baseURL: BASE,
      extraHTTPHeaders: {
        'Content-Type': 'application/json',
        'X-API-Key': 'ak_not_a_real_key',
      },
    });
    const enroll = await isolated.post('/api/v1/launcher/enroll', {
      data: {
        api_key: 'ak_not_a_real_key',
        name: `e2e-bad-${Date.now()}`,
        purpose: 'negative test',
        machine_hostname: 'test-host',
        platform: 'linux-x86_64',
        launcher_version: 'test',
        deployment_mode: 'launcher-linux-netns',
      },
    });
    expect([401, 403]).toContain(enroll.status());
    await isolated.dispose();
  });
});
