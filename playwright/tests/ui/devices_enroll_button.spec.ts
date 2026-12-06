import { test } from '@playwright/test';

const FRONTEND = 'http://localhost:3000';
const EMAIL = 'admin@agentum.local';
const PASSWORD = 'admin123#';

async function loginViaZitadel(page: any) {
  await page.goto(`${FRONTEND}/login`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);

  // Click "Continue with Zitadel" — first button on the form
  await page.getByRole('button', { name: /continue with zitadel/i }).click();
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2500);

  console.log('After SSO click, URL:', page.url());

  // Zitadel login screen — fill username
  const usernameField = page.locator('input[name="loginName"], input[name="username"], input[type="text"], input[type="email"]').first();
  if (await usernameField.count() > 0) {
    await usernameField.fill(EMAIL);
    await page.locator('button[type="submit"], button:has-text("Next")').first().click();
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(2000);
  }

  const passwordField = page.locator('input[type="password"]').first();
  if (await passwordField.count() > 0) {
    await passwordField.fill(PASSWORD);
    await page.locator('button[type="submit"], button:has-text("Sign in"), button:has-text("Next")').first().click();
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(3000);
  }

  console.log('After credentials, URL:', page.url());
}

test('Visual review: onboard sheet via Zitadel SSO', async ({ page }) => {
  await loginViaZitadel(page);

  if (page.url().includes('/login') || page.url().includes(':8080')) {
    console.log('Login still pending — page text:');
    console.log((await page.locator('body').innerText().catch(() => '')).substring(0, 600));
    await page.screenshot({ path: '/tmp/onboard_login_state.png', fullPage: true });
    return;
  }

  await page.goto(`${FRONTEND}/devices`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2500);
  await page.screenshot({ path: '/tmp/onboard_step0_devices.png', fullPage: true });

  const enrollBtn = page.locator('[data-testid="enroll-device-btn"]');
  if (await enrollBtn.count() === 0) {
    console.log('Enroll button missing.');
    return;
  }
  await enrollBtn.click();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: '/tmp/onboard_step1_mint.png', fullPage: true });

  const mintBtn = page.getByRole('button', { name: /mint launcher key/i });
  if (await mintBtn.count() > 0) {
    await mintBtn.click();
    await page.waitForTimeout(3000);
    await page.screenshot({ path: '/tmp/onboard_step2_install.png', fullPage: true });
  }

  console.log('Screenshots written to /tmp/onboard_step{0,1,2}_*.png');
});
