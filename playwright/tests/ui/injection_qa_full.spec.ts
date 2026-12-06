import { test, expect } from '@playwright/test';

async function loginAdmin(page: any) {
  await page.goto('http://localhost:3000/login');
  await page.waitForLoadState('networkidle');
  
  await page.locator('#email').fill('admin@agentum.local');
  await page.locator('#password').fill(process.env.ZITADEL_ADMIN_PASSWORD ?? 'Admin@Agentum1!');
  await page.locator('button[type="submit"]:not([disabled])').filter({ hasText: 'Sign in' }).first().click();
  
  // Wait for redirect after login
  await page.waitForURL((url: URL) => !url.pathname.includes('/login'), { timeout: 10000 });
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(1000);
  console.log('Logged in, current URL:', page.url());
}

test.describe('Injection Detection Dashboard Investigation', () => {
  test('Login and capture alerts page showing injection alert', async ({ page }) => {
    await loginAdmin(page);
    
    await page.goto('http://localhost:3000/alerts');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(3000);
    await page.screenshot({ path: '/tmp/alerts_page.png', fullPage: true });
    
    const url = page.url();
    const content = await page.content();
    console.log('Alerts URL:', url);
    
    const hasInjection = content.includes('injection') || content.includes('Injection');
    const hasPolicyDeny = content.includes('policy_deny') || content.includes('policy deny');
    const hasDeny = content.includes('deny');
    const hasPromptInjection = content.includes('prompt_injection_detected') || content.includes('prompt injection');
    
    console.log('Has injection content:', hasInjection);
    console.log('Has policy_deny:', hasPolicyDeny);
    console.log('Has deny outcome:', hasDeny);
    console.log('Has prompt_injection_detected:', hasPromptInjection);
    
    // Get all text visible in page
    const bodyText = await page.locator('body').innerText();
    console.log('--- PAGE TEXT SAMPLE (first 2000 chars) ---');
    console.log(bodyText.substring(0, 2000));
  });

  test('Login and expand injection alert to see detail fields', async ({ page }) => {
    await loginAdmin(page);
    
    await page.goto('http://localhost:3000/alerts');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(3000);
    
    // Find "Prompt injection" alert and click its expand chevron
    const injectionAlertText = page.getByText(/prompt injection/i).first();
    const exists = await injectionAlertText.count();
    console.log('Injection alert text found:', exists);
    
    if (exists > 0) {
      // Click the expand button near it
      const parentRow = injectionAlertText.locator('..').locator('..').locator('..');
      const chevron = parentRow.locator('button').first();
      await chevron.click().catch(() => console.log('Could not click chevron'));
      await page.waitForTimeout(500);
    }
    
    // Also try clicking any chevron button
    const chevrons = page.locator('button[aria-label*="xpand"], button[aria-expanded]');
    const chevronCount = await chevrons.count();
    console.log('Chevron buttons found:', chevronCount);
    if (chevronCount > 0) {
      await chevrons.first().click().catch(() => {});
      await page.waitForTimeout(500);
    }
    
    await page.screenshot({ path: '/tmp/alerts_expanded.png', fullPage: true });
    
    const bodyText = await page.locator('body').innerText();
    console.log('--- EXPANDED CONTENT (first 3000 chars) ---');
    console.log(bodyText.substring(0, 3000));
  });

  test('Login and capture audit page', async ({ page }) => {
    await loginAdmin(page);
    
    await page.goto('http://localhost:3000/audit');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(3000);
    await page.screenshot({ path: '/tmp/audit_page.png', fullPage: true });
    
    console.log('Audit URL:', page.url());
    const content = await page.content();
    const bodyText = await page.locator('body').innerText();
    
    const hasPolicyDeny = content.includes('policy_deny');
    const hasInjection = content.includes('injection');
    const hasDeny = content.includes('deny');
    
    console.log('Has policy_deny:', hasPolicyDeny);
    console.log('Has injection:', hasInjection);
    console.log('Has deny:', hasDeny);
    console.log('--- AUDIT PAGE TEXT (first 2000 chars) ---');
    console.log(bodyText.substring(0, 2000));
  });
});
