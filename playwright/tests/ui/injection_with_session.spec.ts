import { test, expect } from '@playwright/test';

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

test('Alerts page - show injection alert and UI rendering', async ({ page }) => {
  await page.goto('http://localhost:3000/alerts');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(3000);
  
  console.log('Alerts URL:', page.url());
  await page.screenshot({ path: '/tmp/alerts_page.png', fullPage: true });
  
  const bodyText = await page.locator('body').innerText();
  console.log('=== ALERTS PAGE FULL TEXT ===');
  console.log(bodyText);
  console.log('=== END ALERTS PAGE ===');
  
  const hasInjection = bodyText.includes('injection') || bodyText.includes('Injection');
  const hasDeny = bodyText.includes('deny') || bodyText.includes('Deny');
  console.log('Has injection text:', hasInjection);
  console.log('Has deny text:', hasDeny);
  
  // Check for specific badge text
  const badges = await page.locator('[class*="badge"], [class*="Badge"]').allInnerTexts();
  console.log('All badges:', badges);
});

test('Alerts page - expand injection alert detail', async ({ page }) => {
  await page.goto('http://localhost:3000/alerts');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(3000);
  
  // Find and click the first expand button (chevron)
  const expandBtns = page.locator('button[aria-label*="Expand"], button[aria-label*="pand"]');
  const count = await expandBtns.count();
  console.log('Expand buttons count:', count);
  
  if (count > 0) {
    await expandBtns.first().click();
    await page.waitForTimeout(500);
  } else {
    // Try any button that has a chevron icon
    const allButtons = await page.$$('button');
    console.log('Total buttons:', allButtons.length);
    for (const btn of allButtons.slice(0, 5)) {
      const label = await btn.getAttribute('aria-label');
      const ariaExpanded = await btn.getAttribute('aria-expanded');
      console.log('Button:', { label, ariaExpanded });
    }
    // Click the first button with disabled=false
    if (allButtons.length > 0) {
      await allButtons[0].click().catch(() => {});
    }
  }
  
  await page.screenshot({ path: '/tmp/alerts_expanded.png', fullPage: true });
  const bodyText = await page.locator('body').innerText();
  console.log('=== EXPANDED PAGE TEXT ===');
  console.log(bodyText.substring(0, 5000));
  console.log('=== END ===');
});

test('Audit page - show policy_deny events', async ({ page }) => {
  await page.goto('http://localhost:3000/audit');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(3000);
  
  console.log('Audit URL:', page.url());
  await page.screenshot({ path: '/tmp/audit_page.png', fullPage: true });
  
  const bodyText = await page.locator('body').innerText();
  console.log('=== AUDIT PAGE FULL TEXT ===');
  console.log(bodyText.substring(0, 5000));
  console.log('=== END AUDIT PAGE ===');
  
  const hasPolicyDeny = bodyText.includes('policy_deny') || bodyText.includes('policy deny');
  const hasInjection = bodyText.includes('injection');
  console.log('Has policy_deny:', hasPolicyDeny);
  console.log('Has injection:', hasInjection);
});
