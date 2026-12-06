// One-shot validator for the 6 UX issues the user reported against WS-V2-09b.
// Logs in as admin@acme.test, walks the workspaces → project → audit flow,
// captures screenshots + DOM measurements so we can cite the gap precisely.
import { chromium } from "@playwright/test"
import fs from "node:fs"

const OUT = "scripts/v2-09b-out"
fs.mkdirSync(OUT, { recursive: true })

const BASE = "http://localhost:3000"
const EMAIL = "admin@acme.test"
const PWD = "AcmeAdmin#2026"

const log = (...a) => console.log("[09b]", ...a)
const ts = () => new Date().toISOString().replace(/[:.]/g, "-").slice(11, 19)

const browser = await chromium.launch({ headless: true })
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
const page = await ctx.newPage()

async function shot(name) {
  const f = `${OUT}/${ts()}-${name}.png`
  await page.screenshot({ path: f, fullPage: false })
  log("📸", f)
}

async function fullshot(name) {
  const f = `${OUT}/${ts()}-${name}-full.png`
  await page.screenshot({ path: f, fullPage: true })
  log("📸", f)
}

async function measureChrome(label) {
  const m = await page.evaluate(() => {
    const top = (sel) => {
      const el = document.querySelector(sel)
      if (!el) return null
      const r = el.getBoundingClientRect()
      return { x: r.x, y: r.y, w: r.width, h: r.height }
    }
    return {
      lupiShell: top('[data-testid="lupi-shell"]'),
      workspaceHeader: top('[data-testid="workspace-header"]'),
      workspaceTabStrip: top('[data-testid="workspace-tab-strip"]'),
      projectTabStrip: top('[data-testid="project-tab-strip"]'),
      breadcrumb: top('[data-testid="breadcrumb-row"]'),
      breadcrumbItems: document.querySelectorAll('[data-testid="breadcrumb"] a, [data-testid="breadcrumb"] span').length,
      pageHeader: top('main h1') ?? top("main h2"),
      mainContentTop: top("main")?.y ?? null,
      // Specific testids the WS-V2-09b spec promised
      dockableTopBar: document.querySelectorAll('[data-testid*="dockable-top-bar"]').length,
      groupSeparators: document.querySelectorAll('[data-testid="group-separator"]').length,
      projectTabs: document.querySelectorAll('[data-testid^="project-tab-"]').length,
      workspaceTabs: document.querySelectorAll('[data-testid^="workspace-tab-"]').length,
      url: location.pathname,
    }
  })
  log(`  measurements[${label}]:`, JSON.stringify(m, null, 2))
  return m
}

try {
  // ── login ──────────────────────────────────────────────────────────
  await page.goto(`${BASE}/login`)
  await page.locator('input[name="email"]').fill(EMAIL)
  await page.locator('input[name="password"]').fill(PWD)
  await Promise.all([
    page.waitForLoadState("networkidle"),
    page.getByRole("button", { name: /^sign in$/i }).click(),
  ])
  log("✅ logged in. landed at:", page.url())
  await fullshot("01-landing")

  // ── pick the Acme workspace card ───────────────────────────────────
  await page.goto(`${BASE}/workspaces`)
  await page.waitForLoadState("networkidle")
  await fullshot("02-workspaces-list")

  // Use the API to discover a real workspace + project (avoids fragile locators)
  const ids = await page.evaluate(async () => {
    const wsList = await fetch("/api/v1/workspaces", { headers: { accept: "application/json" } }).then(r => r.json())
    // Prefer a workspace that already has projects (skip empty ones)
    const ws = wsList?.workspaces?.find(w => (w.project_count ?? 0) > 0) ?? wsList?.workspaces?.[0]
    if (!ws) return { error: "no workspaces", wsList }
    const projList = await fetch(`/api/v1/workspaces/${ws.workspace_id}/projects`, { headers: { accept: "application/json" } }).then(r => r.json())
    const proj = projList?.projects?.find(p => p.agent_id) || projList?.projects?.[0]
    return { ws: ws.workspace_id, proj: proj?.project_id, wsList, projList }
  })
  log("discovered ids:", JSON.stringify({ ws: ids.ws, proj: ids.proj }))
  if (!ids.ws || !ids.proj) {
    log("⚠️ cannot find a project; payload:", JSON.stringify(ids).slice(0, 600))
    throw new Error("no workspace/project to walk")
  }

  // ── workspace overview ─────────────────────────────────────────────
  await page.goto(`${BASE}/workspaces/${ids.ws}`)
  await page.waitForLoadState("networkidle")
  log("workspace overview url:", page.url())
  await fullshot("03-workspace-overview")
  const wsUrl = page.url()
  await measureChrome("workspace-overview")

  // ── project home (real project, not the /new wizard) ─────────────
  await page.goto(`${BASE}/workspaces/${ids.ws}/projects/${ids.proj}`)
  await page.waitForLoadState("networkidle")
  log("project home url:", page.url())
  await fullshot("04-project-home")
  await measureChrome("project-home")

  // ── navigate to project audit ──────────────────────────────────────
  // Click the Audit tab from the project strip
  const auditTab = page.locator('[data-testid="project-tab-audit"]').first()
  if (await auditTab.isVisible().catch(() => false)) {
    await auditTab.click()
    await page.waitForLoadState("networkidle")
    log("project audit url:", page.url())
    await fullshot("05-project-audit")
    await measureChrome("project-audit")
  } else {
    log("⚠️ project-tab-audit not visible — capturing what IS visible")
    const tabs = await page.locator('[data-testid^="project-tab-"]').evaluateAll(els =>
      els.map(e => ({ testid: e.dataset.testid, label: e.textContent?.trim(), visible: e.offsetParent !== null }))
    )
    log("project tabs found:", JSON.stringify(tabs))
  }

  // ── try the Integrations tab — does it stay in-page or jump to /integrations? ─
  const integTab = page.locator('[data-testid="project-tab-integrations"]').first()
  if (await integTab.isVisible().catch(() => false)) {
    const hrefBefore = page.url()
    await integTab.click()
    await page.waitForLoadState("networkidle")
    log(`integrations: ${hrefBefore} → ${page.url()}`)
    await fullshot("06-integrations-landing")
    await measureChrome("integrations-landing")
  } else {
    log("⚠️ project-tab-integrations not visible")
  }

  // ── back to a project sub-route to validate breadcrumb ───────────────
  // Visit audit, then look for an event row to drill into
  const projPath = wsUrl.replace(/\/$/, "") + "/projects"
  const projects = await page.evaluate(async (p) => {
    try {
      const r = await fetch(p, { headers: { accept: "application/json" } })
      const text = await r.text()
      return text.slice(0, 600)
    } catch (e) {
      return `err: ${e.message}`
    }
  }, "/api/v1" + new URL(projPath, "http://x").pathname)
  log("projects list (api):", projects.slice(0, 200))

  // ── Look for the breadcrumb row testid at every depth ────────────────
  // Try /audit, /audit/something, /policies
  const ws = (page.url().match(/\/workspaces\/([^/]+)/) || [])[1]
  const p = (page.url().match(/\/projects\/([^/]+)/) || [])[1]
  if (ws && p) {
    for (const sub of ["audit", "alerts", "policies", "integrations"]) {
      await page.goto(`${BASE}/workspaces/${ws}/projects/${p}/${sub}`)
      await page.waitForLoadState("networkidle")
      const has = await page.locator('[data-testid="breadcrumb-row"]').count()
      log(`  ${sub}: breadcrumb-row count = ${has}, url = ${page.url()}`)
      await shot(`breadcrumb-${sub}`)
    }
  }

  // ── Tab-strip stacking check — is there a workspace-tab-strip AT project scope? ─
  if (ws && p) {
    await page.goto(`${BASE}/workspaces/${ws}/projects/${p}`)
    await page.waitForLoadState("networkidle")
    const stack = await page.evaluate(() => {
      const ws = document.querySelector('[data-testid="workspace-tab-strip"]')
      const pr = document.querySelector('[data-testid="project-tab-strip"]')
      return {
        workspaceStrip: ws ? { y: ws.getBoundingClientRect().y, h: ws.getBoundingClientRect().height } : null,
        projectStrip: pr ? { y: pr.getBoundingClientRect().y, h: pr.getBoundingClientRect().height } : null,
      }
    })
    log("stacking at /workspaces/{ws}/projects/{p}:", JSON.stringify(stack))
    await fullshot("07-project-home-stack")
  }
} catch (e) {
  log("FATAL:", e.message)
  await fullshot("99-error")
}

await browser.close()
log("done — output in scripts/v2-09b-out/")
