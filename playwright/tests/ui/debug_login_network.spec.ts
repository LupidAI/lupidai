import { test, expect } from '@playwright/test';

test('Debug login network', async ({ page }) => {
  // Intercept network requests
  const requests: string[] = [];
  page.on('request', req => {
    if (req.url().includes('auth') || req.url().includes('signIn')) {
      requests.push(`${req.method()} ${req.url()}`);
    }
  });
  
  const responses: string[] = [];
  page.on('response', res => {
    if (res.url().includes('auth') || res.url().includes('signIn')) {
      responses.push(`${res.status()} ${res.url()}`);
    }
  });
  
  await page.goto('http://localhost:3000/login');
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);
  
  await page.locator('#email').fill('admin@agentum.local');
  await page.locator('#password').fill('admin123#');
  
  // Wait for sign in button to be enabled
  await page.waitForTimeout(2000);
  
  const isDisabled = await page.locator('button[type="submit"]').isDisabled();
  console.log('Submit button disabled:', isDisabled);
  
  await page.locator('button[type="submit"]').click({ force: true });
  await page.waitForTimeout(3000);
  
  console.log('Network requests:', requests);
  console.log('Network responses:', responses);
  console.log('Final URL:', page.url());
  
  // Check for error messages
  const errorText = await page.locator('.text-destructive, [role="alert"]').allInnerTexts();
  console.log('Error messages:', errorText);
  
  await page.screenshot({ path: '/tmp/login_debug.png' });
});
