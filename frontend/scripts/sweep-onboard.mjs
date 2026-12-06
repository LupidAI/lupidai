// Continuation sweep: walks the onboard wizard at /projects/<id>/onboard
import { chromium } from "@playwright/test"
import fs from "node:fs"

const OUT = "scripts/sweep-out"
fs.mkdirSync(OUT, { recursive: true })

const BASE = "http://localhost:3000"
const EMAIL = "admin@acme.test"
const PWD = "AcmeAdmin#2026"
const WS_ID = "07873c0a-be90-4b57-8a4b-255a0a1698b7"

const events = { pageerror: [], failed: [], requests: [] }
const log = (...a) => console.log("[onboard]", ...a)
const ts = () => new Date().toISOString().replace(/[:.]/g, "-").slice(11, 19)

const browser = await chromium.launch({ headless: true })
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } })
const page = await ctx.newPage()

page.on("pageerror", e => events.pageerror.push({ message: e.message }))
page.on("request", r => { if (r.url().includes("/api/")) events.requests.push({ method: r.method(), url: r.url().replace(BASE, "") }) })
page.on("response", async r => {
  if (r.status() >= 400 && !r.url().includes("/_next/")) {
    let body = ""; try { body = (await r.text()).slice(0, 700) } catch {}
    events.failed.push({ url: r.url().replace(BASE, ""), status: r.status(), body })
    log("⚠️", r.status(), r.url().replace(BASE, ""))
  }
})

async function shot(name) { const f = `${OUT}/${ts()}-${name}.png`; await page.screenshot({ path: f, fullPage: true }); log("📸", f) }
async function dump(name) { const f = `${OUT}/${ts()}-${name}.txt`; fs.writeFileSync(f, await page.evaluate(() => document.body.innerText)); log("📝", f) }

async function loginAndCreateProject() {
  await page.goto(`${BASE}/login`)
  await page.locator('input[name="email"]').fill(EMAIL)
  await page.locator('input[name="password"]').fill(PWD)
  await Promise.all([
    page.waitForLoadState("networkidle"),
    page.getByRole("button", { name: /^sign in$/i }).click(),
  ])
  await page.goto(`${BASE}/workspaces/${WS_ID}/projects/new`)
  await page.waitForSelector('[data-testid="project-name-input"]', { timeout: 15000 })

  const projName = `onboard-test-${Date.now().toString(36)}`
  await page.getByTestId("project-name-input").fill(projName)
  await page.getByTestId("wizard-archetype-proprietary_orchestrator").click()
  await page.waitForTimeout(300)
  await page.getByTestId("wizard-step-1-next").click()
  await page.waitForTimeout(800)
  // step 2: skip (defaults are fine for this sweep)
  await page.getByRole("button", { name: /^next$/i }).last().click()
  await page.waitForTimeout(800)
  // step 3: create
  await page.getByRole("button", { name: /create project|^create$/i }).first().click()
  await page.waitForTimeout(3000)
  log("project created, url:", page.url())
  return projName
}

try {
  const projName = await loginAndCreateProject()
  await shot("01-after-create")
  await dump("01-after-create")
  log("current url:", page.url())

  // Wizard step inspection
  const inputs = await page.locator("input, textarea, select").evaluateAll(els => els.map(e => ({
    tag: e.tagName, name: e.name, type: e.type, id: e.id, testid: e.dataset.testid, placeholder: e.placeholder, value: e.value?.slice(0,50)
  })))
  log("FORM INPUTS:")
  inputs.forEach(i => console.log("  ", JSON.stringify(i)))

  const buttons = await page.locator("button").evaluateAll(els => els.map(e => ({
    text: e.innerText.trim().slice(0, 60), testid: e.dataset.testid, disabled: e.disabled,
  })))
  log("BUTTONS:")
  buttons.filter(b => !b.text.match(/^(Search|comfort mode|Switch to|↩|Skip navigation|Click|Acme|Toggle|Workspaces|comfort|Internal|Proprietary|Permission|Custom)$/i)).forEach(b => console.log("  ", JSON.stringify(b)))

  // Try to advance the onboard wizard
  log("\n→ attempting onboard wizard advancement")
  // Look for typical onboard fields: name, framework, etc.
  const onboardName = page.locator('[data-testid*="agent-name"], [data-testid="onboard-name"], input[name="name"]').first()
  if (await onboardName.count() > 0) {
    await onboardName.fill(`${projName}-agent`)
    log("filled agent name")
  } else log("no agent name input")

  // Capture network requests so far
  log("\n=== Network reqs so far (API only) ===")
  events.requests.slice(-20).forEach(r => console.log("  ", r.method, r.url))

  await shot("02-onboard-final")
} catch (e) {
  log("FATAL:", e.message)
  await shot("99-error")
}

fs.writeFileSync(`${OUT}/onboard-events.json`, JSON.stringify(events, null, 2))
log("\n=== failed responses ===")
events.failed.forEach(f => console.log(`  [${f.status}] ${f.url}\n    ${f.body.slice(0, 300)}`))

await browser.close()
