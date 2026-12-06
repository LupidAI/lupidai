import { test, expect } from '@playwright/test';

test.describe('Injection Detection Dashboard Investigation', () => {
  test.beforeEach(async ({ page }) => {
    // Login first
    await page.goto('http://localhost:3000/login');
    await page.waitForLoadState('networkidle');
    
    // Fill in login form
    await page.fill('input[type="email"], input[name="email"], input[placeholder*="email" i], input[placeholder*="Email" i]', 'admin@agentum.local');
    await page.fill('input[type="password"], input[name="password"], input[placeholder*="password" i]', 'admin123');
    await page.click('button[type="submit"]');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(2000);
  });

  test('Capture Alerts page showing injection alert', async ({ page }) => {
    await page.goto('http://localhost:3000/alerts');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(2000);
    await page.screenshot({ path: '/tmp/alerts_page.png', fullPage: true });
    
    const content = await page.content();
    console.log('Page title:', await page.title());
    console.log('URL:', page.url());
    
    // Look for injection-related text
    const hasInjection = content.includes('injection') || content.includes('Injection');
    console.log('Has injection content:', hasInjection);
    
    // Check what alert types appear
    const alertTypes = await page.locator('[class*="badge"]').allTextContents();
    console.log('Alert type badges:', alertTypes);
  });

  test('Capture Audit page showing policy_deny event', async ({ page }) => {
    await page.goto('http://localhost:3000/audit');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(2000);
    await page.screenshot({ path: '/tmp/audit_page.png', fullPage: true });
    
    console.log('Audit URL:', page.url());
    const content = await page.content();
    const hasPolicyDeny = content.includes('policy_deny');
    const hasInjection = content.includes('injection');
    console.log('Has policy_deny in audit:', hasPolicyDeny);
    console.log('Has injection in audit:', hasInjection);
  });

  test('Expand injection alert to see detail fields', async ({ page }) => {
    await page.goto('http://localhost:3000/alerts');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(2000);
    
    // Click expand on first critical alert
    const expandButtons = page.locator('button[aria-label*="Expand"], button[aria-label*="xpand"]');
    const count = await expandButtons.count();
    console.log('Expand buttons found:', count);
    
    if (count > 0) {
      await expandButtons.first().click();
      await page.waitForTimeout(500);
    }
    
    await page.screenshot({ path: '/tmp/alerts_expanded.png', fullPage: true });
    
    // Also try clicking chevron buttons
    const chevronButtons = page.locator('button').filter({ has: page.locator('svg') }).first();
    await chevronButtons.click().catch(() => {});
    await page.waitForTimeout(500);
    await page.screenshot({ path: '/tmp/alerts_expanded2.png', fullPage: true });
  });
});
