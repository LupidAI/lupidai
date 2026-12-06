import { chromium } from "@playwright/test"
const browser = await chromium.launch({ headless: true })
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } })
const page = await ctx.newPage()
await page.goto("http://localhost:3000/login")
await page.locator('input[name="email"]').fill("admin@acme.test")
await page.locator('input[name="password"]').fill("AcmeAdmin#2026")
await Promise.all([
  page.waitForLoadState("networkidle"),
  page.getByRole("button", { name: /^sign in$/i }).click(),
])
console.log("post-login url:", page.url())

await page.goto("http://localhost:3000/workspaces/07873c0a-be90-4b57-8a4b-255a0a1698b7/projects/new")
await page.waitForLoadState("networkidle")
await page.waitForTimeout(2000)

// Dump all inputs + buttons on the page
const inputs = await page.locator("input").evaluateAll(els => els.map(e => ({
  name: e.name, type: e.type, id: e.id, placeholder: e.placeholder, dataTestid: e.dataset.testid,
})))
console.log("INPUTS:", JSON.stringify(inputs, null, 2))

const buttons = await page.locator("button").evaluateAll(els => els.map(e => ({
  text: e.innerText.trim().slice(0, 60), type: e.type, dataTestid: e.dataset.testid, disabled: e.disabled,
})))
console.log("BUTTONS:", JSON.stringify(buttons, null, 2))

const testids = await page.locator("[data-testid]").evaluateAll(els => els.map(e => e.dataset.testid).filter(t => t))
console.log("TEST IDS:", JSON.stringify(testids, null, 2))

await browser.close()
