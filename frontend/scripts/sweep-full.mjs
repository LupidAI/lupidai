// End-to-end sweep: create project → onboard agent (all 4 steps) → land on project home → toggle addons
import { chromium } from "@playwright/test"
import fs from "node:fs"

const OUT = "scripts/sweep-out"
fs.mkdirSync(OUT, { recursive: true })

const BASE = "http://localhost:3000"
const EMAIL = "admin@acme.test"
const PWD = "AcmeAdmin#2026"
const WS_ID = "07873c0a-be90-4b57-8a4b-255a0a1698b7"

const events = { pageerror: [], failed: [], requests: [] }
const log = (...a) => console.log("[full]", ...a)
const ts = () => new Date().toISOString().replace(/[:.]/g, "-").slice(11, 19)

const browser = await chromium.launch({ headless: true })
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } })
const page = await ctx.newPage()

page.on("pageerror", e => events.pageerror.push({ message: e.message }))
page.on("request", r => { if (r.url().includes("/api/v1/")) events.requests.push({ method: r.method(), url: r.url().replace(BASE, "") }) })
page.on("response", async r => {
  if (r.status() >= 400 && !r.url().includes("/_next/static/")) {
    let body = ""; try { body = (await r.text()).slice(0, 700) } catch {}
    events.failed.push({ url: r.url().replace(BASE, ""), status: r.status(), body })
    log("⚠️", r.status(), r.url().replace(BASE, ""))
  }
})

async function shot(name) { const f = `${OUT}/${ts()}-${name}.png`; await page.screenshot({ path: f, fullPage: true }); log("📸", f) }
async function dump(name) { const f = `${OUT}/${ts()}-${name}.txt`; fs.writeFileSync(f, await page.evaluate(() => document.body.innerText)); log("📝", f) }
async function inspectButtons(label) {
  const btns = await page.locator("button:visible").evaluateAll(els => els.map(e => ({
    text: e.innerText.trim().slice(0, 50), testid: e.dataset.testid, disabled: e.disabled,
  })))
  log(`  buttons[${label}]:`)
  btns.forEach(b => { if (b.text && !b.text.match(/^(Search|comfort|Switch|↩|Skip nav|Click|Acme|Toggle|Workspaces)$/i)) console.log("    ", JSON.stringify(b)) })
}

try {
  // login
  await page.goto(`${BASE}/login`)
  await page.locator('input[name="email"]').fill(EMAIL)
  await page.locator('input[name="password"]').fill(PWD)
  await Promise.all([
    page.waitForLoadState("networkidle"),
    page.getByRole("button", { name: /^sign in$/i }).click(),
  ])

  // ── create project ───────────────────────────────────────────────
  await page.goto(`${BASE}/workspaces/${WS_ID}/projects/new`)
  await page.waitForSelector('[data-testid="project-name-input"]', { timeout: 15000 })
  const projName = `e2e-${Date.now().toString(36)}`
  await page.getByTestId("project-name-input").fill(projName)
  await page.getByTestId("wizard-archetype-proprietary_orchestrator").click()
  await page.waitForTimeout(300)
  await page.getByTestId("wizard-step-1-next").click()
  await page.waitForTimeout(800)
  await page.getByRole("button", { name: /^next$/i }).last().click()
  await page.waitForTimeout(800)
  await page.getByRole("button", { name: /create project|^create$/i }).first().click()
  await page.waitForURL(/\/onboard$/, { timeout: 10000 })
  log("✅ project created. url:", page.url())
  await shot("01-onboard-step1")

  // ── onboard wizard step 1: Agent ─────────────────────────────────
  log("\n→ STEP 1: Agent details")
  await page.getByTestId("agent-name-input").fill(`${projName}-agent`)
  await page.getByTestId("agent-purpose-input").fill("Customer support automation for Acme test deployment")
  // framework dropdown — see what options exist
  const frameworkOpts = await page.locator('[data-testid="agent-framework-select"] option').evaluateAll(els => els.map(e => ({ value: e.value, text: e.innerText })))
  log("  framework options:", JSON.stringify(frameworkOpts))
  // pick a real value
  const validFw = frameworkOpts.find(o => o.value && o.value !== "")
  if (validFw) {
    await page.locator('[data-testid="agent-framework-select"]').selectOption(validFw.value)
    log("  selected framework:", validFw.value)
  }
  await page.waitForTimeout(500)
  await shot("02-step1-filled")
  await inspectButtons("step1")

  // Click step 1 Next (typically wizard-step-1-next or first enabled Next)
  const step1Next = page.locator('[data-testid="wizard-step-1-next"], button:has-text("Next")').first()
  await step1Next.click().catch(e => log("step1 next err:", e.message))
  await page.waitForTimeout(1500)
  await shot("03-step2")
  await dump("03-step2")

  // ── step 2: Credential ───────────────────────────────────────────
  log("\n→ STEP 2: Credential")
  await inspectButtons("step2")
  // Look for next button on this step
  const step2Next = page.locator('[data-testid="wizard-step-2-next"], button:has-text("Next")').first()
  if (await step2Next.isVisible().catch(() => false)) {
    await step2Next.click()
    await page.waitForTimeout(1500)
  }
  await shot("04-step3")
  await dump("04-step3")

  // ── step 3: Confirm ──────────────────────────────────────────────
  log("\n→ STEP 3: Confirm + Provision")
  await inspectButtons("step3")
  // Click the provision CTA
  const provBtn = page.getByTestId("onboard-provision-cta")
  if (await provBtn.isVisible().catch(() => false)) {
    const enabled = await provBtn.isEnabled()
    log("  onboard-provision-cta enabled:", enabled)
    if (enabled) {
      await provBtn.click()
      await page.waitForTimeout(4000)
      log("  ✅ clicked Provision agent")
    } else {
      log("  ⚠️ provision button disabled — wizard not complete")
    }
  } else {
    log("  ⚠️ provision-cta not found, trying any 'Provision' button")
    await page.getByRole("button", { name: /provision/i }).click().catch(e => log("provision err:", e.message))
    await page.waitForTimeout(4000)
  }
  await shot("05-post-provision")
  await dump("05-post-provision")
  log("url after provision:", page.url())

  // ── step 4: Recommendations (post-provision) ─────────────────────
  log("\n→ STEP 4: Recommendations")
  await inspectButtons("step4")
  // Toggle some recommended add-ons
  const recCards = await page.locator('[data-testid^="recommendation-card-"]').count()
  log("  recommendation cards visible:", recCards)
  // Skip recommendations and finish
  const skip = page.locator('button:has-text("Skip"), button:has-text("Finish"), button:has-text("Done")').first()
  if (await skip.isVisible().catch(() => false)) {
    await skip.click()
    await page.waitForTimeout(2000)
  }
  await shot("06-post-recommendations")
  log("final url:", page.url())

  // ── verify agent registered on backend ───────────────────────────
  log("\n=== Checking project state via API ===")
  const apiBody = await page.evaluate(async (wsId) => {
    const r = await fetch(`/api/v1/workspaces/${wsId}/projects`)
    return await r.text()
  }, WS_ID)
  log("projects API:", apiBody.slice(0, 500))

} catch (e) {
  log("FATAL:", e.message); await shot("99-error"); await dump("99-error")
}

fs.writeFileSync(`${OUT}/full-events.json`, JSON.stringify(events, null, 2))
log("\n=== Network: POST/PATCH/DELETE to /api/v1 ===")
events.requests.filter(r => r.method !== "GET").forEach(r => console.log(" ", r.method, r.url))
log("\n=== failed responses ===")
events.failed.forEach(f => console.log(`  [${f.status}] ${f.url}\n    ${f.body.slice(0, 400)}`))
log("\npage errors:", events.pageerror.length)
events.pageerror.forEach(e => console.log("  ", e.message))

await browser.close()
