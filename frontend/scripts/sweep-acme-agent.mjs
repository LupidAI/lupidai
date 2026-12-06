import { chromium } from "@playwright/test"
import fs from "node:fs"

const OUT = "scripts/sweep-out"
fs.mkdirSync(OUT, { recursive: true })

const BASE = process.env.BASE ?? "http://localhost:3000"
const EMAIL = "admin@acme.test"
const PWD = "AcmeAdmin#2026"
const WS_ID = "07873c0a-be90-4b57-8a4b-255a0a1698b7"

const log = (...a) => console.log("[sweep]", ...a)
const ts = () => new Date().toISOString().replace(/[:.]/g, "-").slice(11, 19)

const events = { console: [], pageerror: [], failed: [] }

const browser = await chromium.launch({ headless: true })
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } })
const page = await ctx.newPage()

page.on("console", m => { if (m.type() === "error" || m.type() === "warning") events.console.push({ type: m.type(), text: m.text() }) })
page.on("pageerror", e => events.pageerror.push({ message: e.message, stack: e.stack.split("\n").slice(0, 5).join("\n") }))
page.on("response", async r => {
  if (r.status() >= 400 && !r.url().includes("/_next/static/")) {
    let body = ""
    try { body = (await r.text()).slice(0, 600) } catch {}
    events.failed.push({ url: r.url().replace(BASE, ""), status: r.status(), body })
    log("⚠️", r.status(), r.url().replace(BASE, ""))
  }
})

async function shot(name) {
  const f = `${OUT}/${ts()}-${name}.png`
  await page.screenshot({ path: f, fullPage: true })
  log("📸", f)
}
async function dump(name) {
  const f = `${OUT}/${ts()}-${name}.txt`
  fs.writeFileSync(f, await page.evaluate(() => document.body.innerText))
  log("📝", f)
}

try {
  // login
  log("→ login")
  await page.goto(`${BASE}/login`)
  await page.locator('input[name="email"]').fill(EMAIL)
  await page.locator('input[name="password"]').fill(PWD)
  await Promise.all([
    page.waitForLoadState("networkidle"),
    page.getByRole("button", { name: /^sign in$/i }).click(),
  ])
  log("post-login:", page.url())

  // /projects/new
  await page.goto(`${BASE}/workspaces/${WS_ID}/projects/new`)
  await page.waitForLoadState("networkidle")
  await page.waitForSelector('[data-testid="project-name-input"]', { timeout: 15000 })

  // Step 1
  const projName = `support-bot-${Date.now().toString(36)}`
  await page.getByTestId("project-name-input").fill(projName)
  log("name:", projName)
  await page.getByTestId("wizard-archetype-proprietary_orchestrator").click()
  await page.waitForTimeout(300)
  await shot("01-step1-filled")

  if (await page.getByTestId("wizard-step-1-next").isEnabled()) {
    await page.getByTestId("wizard-step-1-next").click()
    await page.waitForTimeout(1500)
  } else {
    log("⚠️ Next disabled after filling step 1")
  }
  await shot("02-step2-addons")
  await dump("02-step2-addons")

  // step 2 — inspect addon checkboxes, log them
  const addonInputs = await page.locator("[data-testid^='wizard-addon-']").evaluateAll(els => els.map(e => ({
    testid: e.dataset.testid, tag: e.tagName, checked: e.checked, type: e.type,
  })))
  log("addon controls:", JSON.stringify(addonInputs, null, 2))

  // Toggle one extra addon if visible (e.g. HITL)
  const hitlToggle = page.locator('[data-testid*="hitl"]').first()
  if (await hitlToggle.isVisible().catch(() => false)) {
    await hitlToggle.click().catch(e => log("hitl click err:", e.message))
    log("toggled HITL")
  }

  // Step 2 Next
  const next2 = page.getByTestId("wizard-step-2-next")
  if (await next2.isVisible().catch(() => false)) {
    if (await next2.isEnabled()) {
      await next2.click()
      await page.waitForTimeout(1500)
    } else log("⚠️ step 2 Next disabled")
  } else {
    // Try plain "Next"
    await page.getByRole("button", { name: /^next$/i }).last().click().catch(e => log("step2 next err:", e.message))
    await page.waitForTimeout(1500)
  }
  await shot("03-step3-confirm")
  await dump("03-step3-confirm")

  // Step 3 confirm — find create button
  const createBtn = page.locator('[data-testid*="create"], [data-testid*="confirm"], [data-testid*="submit"]')
    .filter({ hasText: /create|confirm|submit/i }).first()
  if (await createBtn.count() > 0 && await createBtn.isVisible()) {
    log("clicking create button")
    await createBtn.click()
    await page.waitForTimeout(3000)
  } else {
    log("trying generic role=button: Create")
    await page.getByRole("button", { name: /create project|^create$/i }).click().catch(e => log("create err:", e.message))
    await page.waitForTimeout(3000)
  }
  await shot("04-post-create")
  await dump("04-post-create")
  log("post-create url:", page.url())

  // If on project page, look for onboard agent CTA
  if (/\/projects\/[^/]+(\/|$)/.test(page.url()) && !page.url().endsWith("/projects/new")) {
    log("→ project home")
    const onboardCta = page.getByTestId("project-onboard-cta")
    if (await onboardCta.isVisible().catch(() => false)) {
      log("clicking project-onboard-cta")
      await onboardCta.click()
      await page.waitForTimeout(2000)
      await shot("05-agent-onboard")
      await dump("05-agent-onboard")
      log("onboard url:", page.url())

      // Inspect onboard form
      const onboardInputs = await page.locator("input, textarea, select").evaluateAll(els => els.map(e => ({
        tag: e.tagName, name: e.name, type: e.type, placeholder: e.placeholder, testid: e.dataset.testid,
      })))
      log("onboard form inputs:", JSON.stringify(onboardInputs, null, 2))

      const onboardBtns = await page.locator("button").evaluateAll(els => els.map(e => ({
        text: e.innerText.trim().slice(0, 50), testid: e.dataset.testid, disabled: e.disabled,
      })))
      log("onboard buttons:", JSON.stringify(onboardBtns, null, 2))
    } else {
      log("no project-onboard-cta visible")
    }
  }

} catch (e) {
  log("FATAL:", e.message)
  await shot("99-error")
}

fs.writeFileSync(`${OUT}/events.json`, JSON.stringify(events, null, 2))
log("\n=== summary ===")
log("page errors:", events.pageerror.length); events.pageerror.forEach(e => console.log("  err:", e.message))
log("console errors/warnings:", events.console.length); events.console.slice(0, 15).forEach(c => console.log("  ", c.type, ":", c.text.slice(0, 250)))
log("failed responses:", events.failed.length)
events.failed.forEach(f => console.log(`  [${f.status}] ${f.url}\n    ${f.body.slice(0, 300)}`))

await browser.close()
