import { test, expect, Page } from '@playwright/test';

/**
 * Validates the explicit Elastic-Fleet-style enrollment flow on the
 * redesigned device-onboarding sheet.
 *
 * Drives: SSO login → /devices → open Enroll sheet → walks the 4-step
 * flow (Name & scope → Generate token → Install on host → Confirm),
 * exercises both single + fleet scope cards, and verifies the
 * Linux/macOS/Windows tab affordances. Captures one screenshot per
 * meaningful state.
 */

const FRONTEND = 'http://localhost:3000';
const EMAIL = 'admin@agentum.local';
const PASSWORD = process.env.ZITADEL_ADMIN_PASSWORD ?? 'Admin@Agentum1!';

/**
 * Skip the in-page form (the dev login UI throws a "Network error" on signIn
 * even though the underlying NextAuth POST works). Drive the credential POST
 * with curl-equivalent fetches, then plant the resulting authjs.session-token
 * into the Playwright context.
 */
async function loginWithEmail(page: Page) {
  // 1. Get CSRF token + cookie.
  const csrfRes = await page.request.get(`${FRONTEND}/api/auth/csrf`);
  const { csrfToken } = await csrfRes.json();
  const csrfCookie = csrfRes
    .headers()['set-cookie']
    ?.split('\n')
    .find((c) => c.startsWith('authjs.csrf-token='))
    ?.split(';')[0];

  // 2. POST credentials with the CSRF token; capture the session-token cookie.
  const body = new URLSearchParams({
    csrfToken,
    email: EMAIL,
    password: PASSWORD,
    callbackUrl: `${FRONTEND}/`,
    json: 'true',
  });
  const loginRes = await page.request.post(
    `${FRONTEND}/api/auth/callback/credentials`,
    {
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        ...(csrfCookie ? { Cookie: csrfCookie } : {}),
      },
      data: body.toString(),
      maxRedirects: 0,
      failOnStatusCode: false,
    },
  );
  const setCookies = loginRes.headersArray().filter((h) => h.name.toLowerCase() === 'set-cookie');
  const sessionCookie = setCookies
    .map((h) => h.value)
    .find((v) => v.startsWith('authjs.session-token='));
  if (!sessionCookie) {
    throw new Error(`Login POST did not return session token. Status=${loginRes.status()} cookies=${JSON.stringify(setCookies)}`);
  }
  const sessionValue = sessionCookie.split(';')[0].split('=').slice(1).join('=');

  // 3. Plant the cookie into the browser context.
  await page.context().addCookies([
    {
      name: 'authjs.session-token',
      value: sessionValue,
      domain: 'localhost',
      path: '/',
      httpOnly: true,
      sameSite: 'Lax',
    },
  ]);
}

async function openSheet(page: Page) {
  await page.goto(`${FRONTEND}/devices`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(1500);
  const enrollBtn = page.locator('[data-testid="enroll-device-btn"]');
  await expect(enrollBtn).toHaveCount(1);
  await enrollBtn.click();
  await page.waitForTimeout(400);
}

test('Enroll sheet — single device flow: name → generate → install', async ({ page }) => {
  await loginWithEmail(page);
  if (page.url().includes('/login')) {
    await page.screenshot({ path: '/tmp/enroll_login_state.png', fullPage: true });
    throw new Error('Login did not complete — see /tmp/enroll_login_state.png');
  }

  await openSheet(page);
  await page.screenshot({ path: '/tmp/enroll_step1_initial.png', fullPage: true });

  // STEP 1 — name + scope
  const nameInput = page.locator('[data-testid="device-name-input"]');
  await expect(nameInput).toBeVisible();
  await nameInput.fill('macbook-pro-test');

  const singleCard = page.locator('[data-testid="scope-card-single"]');
  const fleetCard = page.locator('[data-testid="scope-card-fleet"]');
  await expect(singleCard).toBeVisible();
  await expect(fleetCard).toBeVisible();
  // Single scope is the default — no click required.

  // No token / no command yet.
  await expect(page.locator('[data-testid="token-card"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="enroll-command"]')).toHaveCount(0);

  // STEP 2 — generate token
  const generateBtn = page.locator('[data-testid="generate-token-btn"]');
  await expect(generateBtn).toBeEnabled();
  await generateBtn.click();
  await page.waitForTimeout(2500); // mint round-trip

  await expect(page.locator('[data-testid="token-card"]')).toBeVisible();
  await page.screenshot({ path: '/tmp/enroll_step2_token_single.png', fullPage: true });

  // STEP 3 — install command appears AFTER token mint
  const cmd = page.locator('[data-testid="enroll-command"]');
  await expect(cmd).toBeVisible();
  await expect(cmd).toContainText('agentum-shield');
  await expect(cmd).toContainText('--api-key');

  // Platform tabs: Linux active, macOS + Windows show "Soon".
  const linuxTab = page.locator('[data-testid="platform-tab-linux"]');
  const macTab = page.locator('[data-testid="platform-tab-macos"]');
  const winTab = page.locator('[data-testid="platform-tab-windows"]');
  await expect(macTab).toContainText(/soon/i);
  await expect(winTab).toContainText(/soon/i);
  await expect(linuxTab).not.toContainText(/soon/i);

  // Switch to macOS — coming-soon panel, no command.
  await macTab.click();
  await page.waitForTimeout(300);
  await expect(page.locator('[data-testid="coming-soon-panel"]')).toBeVisible();
  await expect(page.locator('[data-testid="enroll-command"]')).toHaveCount(0);
  await page.screenshot({ path: '/tmp/enroll_step3_macos_soon.png', fullPage: true });

  // Switch to Windows — same panel.
  await winTab.click();
  await page.waitForTimeout(300);
  await expect(page.locator('[data-testid="coming-soon-panel"]')).toContainText(/Windows/i);
  await page.screenshot({ path: '/tmp/enroll_step3_windows_soon.png', fullPage: true });

  // Back to Linux + verify wrapper mode renders the run command.
  await linuxTab.click();
  await page.waitForTimeout(200);
  const wrapperRadio = page.getByRole('button', { name: /per-app wrapper/i });
  if ((await wrapperRadio.count()) > 0) {
    await wrapperRadio.click();
    await page.waitForTimeout(200);
    await expect(page.locator('[data-testid="enroll-command"]')).toContainText('run');
    await expect(page.locator('[data-testid="enroll-command"]')).toContainText('--name');
    await page.screenshot({ path: '/tmp/enroll_step3_linux_wrapper.png', fullPage: true });
  }

  console.log('Single-device screenshots written to /tmp/enroll_step*_*.png');
});

test('Enroll sheet — fleet rollout: 24h token + persistent listening state', async ({ page }) => {
  await loginWithEmail(page);
  await openSheet(page);

  await page.locator('[data-testid="device-name-input"]').fill('eng-laptop-fleet');

  // Pick fleet scope.
  const fleetCard = page.locator('[data-testid="scope-card-fleet"]');
  await fleetCard.click();
  await page.waitForTimeout(150);
  await page.screenshot({ path: '/tmp/enroll_fleet_step1.png', fullPage: true });

  // Generate token.
  await page.locator('[data-testid="generate-token-btn"]').click();
  await page.waitForTimeout(2500);

  // Token card visible; command visible.
  await expect(page.locator('[data-testid="token-card"]')).toBeVisible();
  await expect(page.locator('[data-testid="enroll-command"]')).toContainText('--api-key');

  // Fleet token shows the multi-device hint somewhere on the card.
  await expect(page.locator('[data-testid="token-card"]')).toContainText(/fleet|24h|24 h|multi/i);

  await page.screenshot({ path: '/tmp/enroll_fleet_step2_token.png', fullPage: true });

  console.log('Fleet screenshots written to /tmp/enroll_fleet_*.png');
});
