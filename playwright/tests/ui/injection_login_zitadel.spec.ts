import { test, expect } from '@playwright/test';

// Zitadel credentials  
const EMAIL = 'admin@agentum.local';
const PASSWORD = 'admin123#';

async function loginWithZitadel(page: any) {
  await page.goto('http://localhost:3000/login');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(1500);
  
  // Fill in the form
  await page.locator('#email').fill(EMAIL);
  await page.locator('#password').fill(PASSWORD);
  
  // Wait for the button to be enabled (signInReady state)
  await page.waitForFunction(() => {
    const btn = document.querySelector('button[type="submit"]');
    return btn && !(btn as HTMLButtonElement).disabled;
  }, { timeout: 5000 });
  
  await page.locator('button[type="submit"]').click();
  
  // Wait for navigation away from login (might go to Zitadel and back)
  await page.waitForTimeout(3000);
  await page.waitForLoadState('networkidle');
  
  console.log('After login, URL:', page.url());
}

test('Login and capture alerts page with injection events', async ({ page }) => {
  await loginWithZitadel(page);
  
  await page.screenshot({ path: '/tmp/after_login.png', fullPage: true });
  console.log('After login URL:', page.url());
  
  if (!page.url().includes('localhost:3000') || page.url().includes('/login')) {
    console.log('Not logged in yet, current page content:');
    const bodyText = await page.locator('body').innerText();
    console.log(bodyText.substring(0, 500));
    return;
  }
  
  await page.goto('http://localhost:3000/alerts');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(3000);
  
  await page.screenshot({ path: '/tmp/alerts_page.png', fullPage: true });
  
  const bodyText = await page.locator('body').innerText();
  console.log('=== ALERTS PAGE TEXT ===');
  console.log(bodyText.substring(0, 4000));
  console.log('=== END ALERTS PAGE ===');
  
  // Check for injection content
  const hasInjection = bodyText.includes('injection') || bodyText.includes('Injection');
  const hasDeny = bodyText.includes('deny') || bodyText.includes('Deny');
  console.log('Has injection:', hasInjection);
  console.log('Has deny:', hasDeny);
});

test('Login and capture audit page showing policy_deny', async ({ page }) => {
  await loginWithZitadel(page);
  
  if (!page.url().includes('localhost:3000') || page.url().includes('/login')) {
    console.log('Not logged in, URL:', page.url());
    return;
  }
  
  await page.goto('http://localhost:3000/audit');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(3000);
  
  await page.screenshot({ path: '/tmp/audit_page.png', fullPage: true });
  
  const bodyText = await page.locator('body').innerText();
  console.log('=== AUDIT PAGE TEXT ===');
  console.log(bodyText.substring(0, 4000));
  console.log('=== END AUDIT PAGE ===');
  
  const hasPolicyDeny = bodyText.includes('policy_deny') || bodyText.includes('policy deny');
  console.log('Has policy_deny:', hasPolicyDeny);
});
