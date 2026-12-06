import { test, expect } from '@playwright/test';

test('Debug login form', async ({ page }) => {
  await page.goto('http://localhost:3000/login');
  await page.waitForLoadState('networkidle');
  
  // Get all input fields
  const inputs = await page.$$('input');
  for (const input of inputs) {
    const type = await input.getAttribute('type');
    const name = await input.getAttribute('name');
    const placeholder = await input.getAttribute('placeholder');
    const id = await input.getAttribute('id');
    console.log('Input:', { type, name, placeholder, id });
  }
  
  // Get all buttons
  const buttons = await page.$$('button');
  for (const btn of buttons) {
    const text = await btn.innerText().catch(() => '');
    console.log('Button:', text);
  }
  
  await page.screenshot({ path: '/tmp/login_page.png', fullPage: true });
});
