import { test } from '@playwright/test';

// Session cookie is supplied by the operator at run time and is NEVER committed.
// Mint one by signing in to the console and exporting the `authjs.session-token`
// cookie, or follow the run-time login flow in devices_enroll_sheet.spec.ts.
const SESSION_TOKEN = process.env.AGENTUM_E2E_SESSION_TOKEN ?? '';

test.skip(
  !SESSION_TOKEN,
  'Set AGENTUM_E2E_SESSION_TOKEN to a console session cookie to run this spec.',
);

test.use({
  storageState: {
    cookies: !SESSION_TOKEN ? [] : [
      {
        name: 'authjs.session-token',
        value: SESSION_TOKEN,
        domain: 'localhost',
        path: '/',
        httpOnly: true,
        secure: false,
        sameSite: 'Lax',
      },
    ],
    origins: [],
  },
});

test('Alerts - expand injection alert to see raw detail', async ({ page }) => {
  // Block SSE to prevent networkidle from hanging
  await page.route('**/alerts/events', route => route.abort());
  
  await page.goto('http://localhost:3000/alerts');
  await page.waitForLoadState('domcontentloaded');
  await page.waitForTimeout(4000);
  
  await page.screenshot({ path: '/tmp/alerts_initial.png', fullPage: true });
  console.log('URL:', page.url());
  
  // Find the first expansion chevron button
  const expandBtns = page.locator('button[aria-label="Expand alert details"]');
  const count = await expandBtns.count();
  console.log('Expand buttons:', count);
  
  if (count > 0) {
    // Click the first one (injection alert should be at top)
    await expandBtns.first().click();
    await page.waitForTimeout(500);
  }
  
  await page.screenshot({ path: '/tmp/alerts_expanded_detail.png', fullPage: true });
  
  const bodyText = await page.locator('body').innerText();
  console.log('=== ALERTS PAGE (expanded) ===');
  console.log(bodyText.substring(0, 5000));
  console.log('=== END ===');
});

test('Audit page - screenshot', async ({ page }) => {
  // Block SSE to prevent networkidle from hanging
  await page.route('**/alerts/events', route => route.abort());
  
  await page.goto('http://localhost:3000/audit');
  await page.waitForLoadState('domcontentloaded');
  await page.waitForTimeout(4000);
  
  await page.screenshot({ path: '/tmp/audit_page_screenshot.png', fullPage: true });
  console.log('Audit URL:', page.url());
  
  const bodyText = await page.locator('body').innerText();
  console.log('=== AUDIT PAGE ===');
  console.log(bodyText.substring(0, 5000));
  console.log('=== END ===');
});
