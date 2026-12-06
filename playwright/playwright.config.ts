import { defineConfig, devices } from '@playwright/test';
import * as crypto from 'crypto';

/** Compute a valid X-Agentum-Operator HMAC header for the admin role.
 *
 *  The secret is resolved from OPERATOR_SECRET_HEX (test-specific) or the
 *  backend's own AGENTUM_OPERATOR_SECRET_HEX. Missing both is a fail-fast
 *  error — previously this fell back to a hardcoded value from an older
 *  agentum.yaml, which silently returned 401 on every real deployment that
 *  provisioned its own secret.
 *
 *  Computed once at test startup — safe because tests finish well within
 *  the 5-minute HMAC window. */
function makeAdminOperatorHeader(): string {
  const secretHex = process.env.OPERATOR_SECRET_HEX
    ?? process.env.AGENTUM_OPERATOR_SECRET_HEX;
  if (!secretHex) {
    throw new Error(
      'OPERATOR_SECRET_HEX (or AGENTUM_OPERATOR_SECRET_HEX) must be set — ' +
      'read the value from your backend .env and export it before running playwright.'
    );
  }
  const secret = Buffer.from(secretHex, 'hex');
  const window = Math.floor(Date.now() / 1000 / 300);
  const tenantId = process.env.TENANT_ID ?? '00000000-0000-0000-0000-000000000001';
  const payload = `admin@agentum.local|admin|${tenantId}|${window}`;
  const hmac = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  return `${payload}.${hmac}`;
}

/**
 * Agentum Playwright Test Configuration
 *
 * API server must be running at BASE_URL before tests execute.
 * Start with: cargo run --bin agentum -- serve --port 7071
 *
 * Override with: BASE_URL=http://localhost:7071 npx playwright test
 */
export default defineConfig({
  testDir: './tests',
  fullyParallel: false,   // sequential — shared DB state
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,             // single worker for ordered API tests
  reporter: [['html', { outputFolder: 'playwright-report' }], ['list']],
  timeout: 30_000,
  use: {
    baseURL: process.env.BASE_URL ?? 'http://localhost:7071',
    extraHTTPHeaders: {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      'X-Agentum-Operator': makeAdminOperatorHeader(),
    },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'api',
      testMatch: 'tests/api/**/*.spec.ts',
    },
    {
      name: 'ui',
      testMatch: 'tests/ui/**/*.spec.ts',
      use: {
        ...devices['Desktop Chrome'],
        // Next.js frontend runs on port 3000; API server is on 7071.
        baseURL: process.env.FRONTEND_URL ?? 'http://localhost:3000',
      },
    },
    {
      name: 'security',
      testMatch: 'tests/security/**/*.spec.ts',
    },
  ],
});
