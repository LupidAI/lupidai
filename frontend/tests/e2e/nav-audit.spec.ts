/**
 * NAV AUDIT — exhaustive, no-mock walk of every navigation surface against
 * the real Docker stack + Rust backend. Born from the WS-22..28 re-home:
 * the global rail, the command palette, the project tab strip, and the
 * per-module intra-navigation all had to stop pointing at the old flat
 * `/alerts`, `/audit`, … paths (which now 404) and point at the
 * project-scoped `/workspaces/{ws}/projects/{p}/{module}` tree instead.
 *
 * WS-V2-16: repointed for the WS-V2-09..13 nav rework. The WS-FE-IA left
 * rails (lupi-shell, tenant/workspace/project sidebars) are gone, replaced
 * by the WS-V2-09 `<TopNav/>` + per-scope horizontal tab strips
 * (`<TenantTabStrip/>`, `<WorkspaceTabStrip/>`, `<ProjectTabStrip/>`). The
 * deleted `/tenant/devices`, `/tenant/clusters`, `/tenant/addons` routes
 * are dropped from the global-route audit. Project navigation now walks the
 * `project-tab-strip` (Overview link + grouped dropdowns) instead of the
 * old `project-sidebar` `project-nav-*` items, and the standalone
 * `/onboard` module route is gone (agents are minted atomically with the
 * project via the WS-V2-13 wizard).
 *
 * UX overhaul W6-T8: repointed again for the W2 sidebar. The horizontal tab
 * strips are gone; one nav config (`lib/nav/config.ts`) drives the
 * always-visible sidebar (`app-sidebar`) and the sub-tab row
 * (`section-tabs-row`). Items keep their pre-W2 ids through `legacyTestId`
 * (top-level items on sidebar rows, children on sub-tabs). For every scope
 * fixture (tenant, workspace, and one project per kind that exists) the
 * "scope fixtures" block asserts that:
 *   - every visible sidebar link and sub-tab link resolves (no 404 / 500 /
 *     bounce to /login);
 *   - no page scrolls horizontally at 1440px (document or `#main-content`);
 *   - every `project-tab-*` id the config declares for that project kind is
 *     rendered and resolves.
 * Fixtures come from `NAV_AUDIT_WORKSPACE_ID` (optional) or the first
 * workspace the operator can see; projects are that workspace's projects,
 * one per kind. A kind with no project is skipped with an annotation (the
 * wizard test below covers a freshly created project as well).
 *
 * This spec clicks/visits every nav target a real operator can reach and
 * asserts none of them 404 / 500 / bounce to /login. Run under the `admin`
 * project (depends on login.setup.ts) with a live stack on :3000.
 */
import { test, expect, type Page } from "@playwright/test"

import { PROJECT_NAV, WORKSPACE_NAV } from "@/lib/nav/config"
import type { NavItem } from "@/lib/nav/types"
import type { ProjectKind } from "@/lib/types"

const SHOTS = "test-results/nav-audit"
const VIEWPORT = { width: 1440, height: 900 } as const
const PROJECT_KINDS: ReadonlyArray<ProjectKind> = ["agent", "endpoint", "infra"]

test.use({ viewport: VIEWPORT })
// Each scope test walks every nav target (tens of real page loads against the
// dev server); the 30s default is far too short.
test.describe.configure({ timeout: 15 * 60_000 })

async function assertHealthy(page: Page, label: string) {
  // Not a Next.js 404.
  const body = await page.locator("body").innerText()
  expect(body, `${label}: should not 404`).not.toContain(
    "This page could not be found",
  )
  expect(body, `${label}: should not 500`).not.toMatch(/internal server error/i)
  // Not bounced to the login page (session / auth regression).
  expect(page.url(), `${label}: should not redirect to /login`).not.toMatch(
    /\/login(\?|$)/,
  )
}

/** Give client-rendered pages (and their `notFound()` paths) a moment to settle. */
async function settle(page: Page) {
  await page.waitForLoadState("domcontentloaded")
  // Dev server pages poll / stream, so `networkidle` may never come; cap it.
  await page.waitForLoadState("networkidle", { timeout: 5_000 }).catch(() => {})
}

/** No horizontal scroll at the current (1440px) viewport — page or shell scroller. */
async function assertNoHorizontalScroll(page: Page, label: string) {
  const overflow = await page.evaluate(() => {
    const over = (el: Element | null) =>
      el ? Math.max(0, el.scrollWidth - el.clientWidth) : 0
    return {
      document: over(document.documentElement),
      main: over(document.getElementById("main-content")),
    }
  })
  expect(overflow.document, `${label}: no horizontal page scroll at ${VIEWPORT.width}px`).toBeLessThanOrEqual(1)
  expect(overflow.main, `${label}: no horizontal scroll in #main-content at ${VIEWPORT.width}px`).toBeLessThanOrEqual(1)
}

/** Visit `href`, then assert it resolved and fits the viewport. */
async function visitAndCheck(page: Page, href: string, label: string) {
  await page.goto(href)
  await settle(page)
  await assertHealthy(page, label)
  await assertNoHorizontalScroll(page, label)
}

/** Same-origin hrefs of the visible links inside `selector`. */
async function visibleLinks(page: Page, selector: string): Promise<{ id: string; href: string }[]> {
  return page.locator(`${selector} a[href]`).evaluateAll((els) =>
    els
      .filter((e) => (e as HTMLElement).getClientRects().length > 0)
      .map((e) => ({
        id: e.getAttribute("data-testid") ?? e.getAttribute("data-nav-id") ?? e.textContent?.trim() ?? "",
        href: e.getAttribute("href") ?? "",
      }))
      .filter((l) => l.href.startsWith("/")),
  )
}

/**
 * Every visible sidebar link of the scope rooted at `rootHref` resolves
 * without a 404 and without horizontal scroll. Returns the hrefs visited.
 */
async function auditSidebar(page: Page, rootHref: string, scope: string): Promise<string[]> {
  await visitAndCheck(page, rootHref, `${scope} root`)
  await expect(page.getByTestId("app-sidebar"), `${scope}: sidebar visible at 1440px`).toBeVisible({
    timeout: 15_000,
  })
  const links = await visibleLinks(page, '[data-testid="app-sidebar"]')
  expect(links.length, `${scope}: sidebar renders nav items`).toBeGreaterThan(0)
  const seen = new Set<string>()
  for (const link of links) {
    if (seen.has(link.href)) continue
    seen.add(link.href)
    await visitAndCheck(page, link.href, `${scope} sidebar ${link.id} → ${link.href}`)
  }
  return [...seen]
}

/** `project-tab-*` ids `PROJECT_NAV` declares for `kind`, split by where they render. */
function projectLegacyIds(kind: ProjectKind) {
  const forKind = (i: NavItem) => !i.allowedKinds?.length || i.allowedKinds.includes(kind)
  const sidebar: string[] = []
  const subtabs: { parent: NavItem; ids: string[] }[] = []
  for (const section of PROJECT_NAV) {
    for (const item of section.items.filter(forKind)) {
      if (item.legacyTestId?.startsWith("project-tab-")) sidebar.push(item.legacyTestId)
      const ids = (item.children ?? [])
        .filter(forKind)
        .map((c) => c.legacyTestId)
        .filter((id): id is string => !!id?.startsWith("project-tab-"))
      if (ids.length) subtabs.push({ parent: item, ids })
    }
  }
  return { sidebar, subtabs }
}

/**
 * The project-scope audit: sidebar walk, every sub-tab row walk, and every
 * legacy `project-tab-*` id for the project's kind renders and resolves.
 */
async function auditProjectScope(page: Page, ws: string, p: string, kind: ProjectKind) {
  const projBase = `/workspaces/${ws}/projects/${p}`
  const scope = `project (${kind})`
  await auditSidebar(page, projBase, scope)

  const { sidebar, subtabs } = projectLegacyIds(kind)

  // Top-level ids live on sidebar rows.
  await page.goto(projBase)
  await settle(page)
  for (const id of sidebar) {
    const row = page.locator(`[data-testid="app-sidebar"] [data-testid="${id}"]`)
    await expect(row, `${scope}: sidebar row ${id} renders`).toBeVisible({ timeout: 15_000 })
  }
  const sidebarHrefs = await page
    .locator('[data-testid="app-sidebar"] [data-testid^="project-tab-"]')
    .evaluateAll((els) => els.map((e) => [e.getAttribute("data-testid") ?? "", e.getAttribute("href") ?? ""] as const))
  for (const [id, href] of sidebarHrefs) {
    expect(href, `${scope}: ${id} has an href`).not.toBe("")
    await visitAndCheck(page, href, `${scope} ${id} → ${href}`)
  }

  // Child ids live on the sub-tab row of their parent destination; walk
  // every sub-tab on that row too.
  for (const { parent, ids } of subtabs) {
    const parentHref = parent.href({ ws, p })
    await visitAndCheck(page, parentHref, `${scope} ${parent.id} sub-tabs`)
    const row = page.getByTestId("section-tabs-row")
    await expect(row, `${scope}: ${parent.id} renders a sub-tab row`).toBeVisible({ timeout: 15_000 })
    for (const id of ids) {
      await expect(row.getByTestId(id), `${scope}: sub-tab ${id} renders`).toBeVisible()
    }
    const tabs = await visibleLinks(page, '[data-testid="section-tabs-row"]')
    for (const tab of tabs) {
      await visitAndCheck(page, tab.href, `${scope} ${parent.id} sub-tab ${tab.id} → ${tab.href}`)
    }
  }
  await page.goto(projBase)
  await settle(page)
  await page.screenshot({ path: `${SHOTS}/scope-project-${kind}.png`, fullPage: true })
}

interface WorkspaceRow {
  workspace_id: string
}
interface ProjectRow {
  project_id: string
  kind?: ProjectKind | null
}

/** The workspace + one project per kind the spec audits (read-only discovery). */
async function discoverFixtures(page: Page): Promise<{
  ws: string | null
  projects: Partial<Record<ProjectKind, string>>
}> {
  let ws = process.env.NAV_AUDIT_WORKSPACE_ID ?? null
  if (!ws) {
    const res = await page.request.get("/api/v1/workspaces")
    expect(res.ok(), "list workspaces").toBe(true)
    const body = (await res.json()) as { workspaces?: WorkspaceRow[] }
    ws = body.workspaces?.[0]?.workspace_id ?? null
  }
  const projects: Partial<Record<ProjectKind, string>> = {}
  if (ws) {
    const res = await page.request.get(`/api/v1/workspaces/${ws}/projects`)
    expect(res.ok(), "list projects").toBe(true)
    const body = (await res.json()) as { projects?: ProjectRow[] }
    for (const row of body.projects ?? []) {
      const kind = row.kind ?? "agent"
      if (!projects[kind]) projects[kind] = row.project_id
    }
  }
  return { ws, projects }
}

/** Global + tenant routes surfaced by the top-nav and the command palette. */
// WS-30a: /agents, /shadow, /orphans removed — pages deleted by WS-30 (the
// agents nav block was removed). /agents now 307-redirects to /workspaces;
// the others 404. The healthy-route audit no longer probes them.
// WS-V2-16: /tenant/devices, /tenant/clusters, /tenant/addons removed — the
// endpoint/cluster/tenant-addon surfaces were dropped in the WS-V2 nav
// rework (they 404 now). The 8 surviving tenant tabs are
// overview/workspaces/operators/groups/audit/compliance/billing/settings,
// all reachable via `<TenantTabStrip/>`.
const GLOBAL_ROUTES = [
  "/workspaces",
  "/tenant",
  "/tenant/workspaces",
  "/tenant/operators",
  "/tenant/groups",
  "/tenant/audit",
  "/tenant/audit/changes",
  "/tenant/compliance",
  "/tenant/billing",
  "/tenant/settings",
  "/tenant/flight-recorder",
  "/tenant/platform/tenants",
  "/tenant/platform/identity-provider",
  "/tenant/platform/siem",
  "/tenant/settings/audit-keys",
  "/tenant/settings/classifications",
  "/tenant/settings/retention",
] as const

/** Every project module route (covers tabs that are hidden when an add-on is off). */
// WS-V2-16: `/onboard` removed — the standalone agent-onboard wizard route
// is deleted (agents are minted atomically with the project by the
// WS-V2-13 create wizard). `/access` added — the WS-V2-14 "who can access"
// panel.
const PROJECT_MODULES = [
  "", // project root (Agent surface — the flat Overview tab)
  "/audit",
  "/alerts",
  "/alert-rules",
  "/alert-rules/new",
  "/sessions",
  "/users",
  "/policies",
  "/policies/builder",
  "/policies/import",
  "/vault",
  "/mcp",
  "/mcp-servers",
  "/mcp-servers/import",
  "/hitl",
  "/api-keys",
  "/addons",
  "/members",
  "/access",
] as const

test.describe("nav audit — scope fixtures (real backend)", () => {
  test("tenant scope: every visible nav item resolves, no horizontal scroll", async ({ page }) => {
    await auditSidebar(page, "/tenant", "tenant")
    // The tenant settings layout has its own grouped sub-nav.
    await visitAndCheck(page, "/tenant/settings", "tenant settings index")
    await page.screenshot({ path: `${SHOTS}/scope-tenant.png`, fullPage: true })
  })

  test("workspace scope: every visible nav item resolves, no horizontal scroll", async ({ page }) => {
    const { ws } = await discoverFixtures(page)
    test.skip(!ws, "no workspace visible to this operator")
    const root = `/workspaces/${ws}`
    await auditSidebar(page, root, "workspace")
    // Walk the sub-tab row of every workspace destination that has children.
    for (const item of WORKSPACE_NAV.flatMap((section) => section.items)) {
      if (!item.children?.length) continue
      const href = item.href({ ws: ws as string, p: "" })
      await visitAndCheck(page, href, `workspace ${item.id}`)
      for (const tab of await visibleLinks(page, '[data-testid="section-tabs-row"]')) {
        await visitAndCheck(page, tab.href, `workspace ${item.id} sub-tab ${tab.id} → ${tab.href}`)
      }
    }
    await page.goto(root)
    await settle(page)
    await page.screenshot({ path: `${SHOTS}/scope-workspace.png`, fullPage: true })
  })

  for (const kind of PROJECT_KINDS) {
    test(`project scope (${kind}): nav items + every project-tab-* id resolve, no horizontal scroll`, async ({
      page,
    }) => {
      const { ws, projects } = await discoverFixtures(page)
      const p = projects[kind]
      test.skip(!ws || !p, `no ${kind} project in the fixture workspace`)
      await auditProjectScope(page, ws as string, p as string, kind)
    })
  }
})

test.describe("nav audit (real backend)", () => {
  test("global + tenant routes all resolve (no 404)", async ({ page }) => {
    for (const route of GLOBAL_ROUTES) {
      await page.goto(route)
      await page.waitForLoadState("domcontentloaded")
      await assertHealthy(page, `global route ${route}`)
    }
    await page.goto("/workspaces")
    await page.screenshot({ path: `${SHOTS}/01-global-ok.png`, fullPage: true })
  })

  test("workspace → project wizard → every tab + module + intra-nav button", async ({
    page,
  }) => {
    // ── 1. Create a workspace via the template-first wizard ─────────────
    // `/workspaces/new` is now a 2-step wizard (WS-31): pick a template
    // (or the blank card) → fill name/slug → confirm. The old single
    // name+create form is gone.
    const unique = `nav-${Date.now().toString(36)}`
    await page.goto("/workspaces/new")
    await expect(page.getByTestId("workspaces-new")).toBeVisible({ timeout: 15_000 })
    // Step 1 — pick the blank template, then advance.
    await page.getByTestId("template-card-blank").click()
    await page.getByTestId("template-step-next").click()
    // Step 2 — basics + confirm.
    await page.getByTestId("workspace-name-input").fill(`Nav ${unique}`)
    const wsSlug = page.getByTestId("workspace-slug-input")
    if (await wsSlug.count()) await wsSlug.fill(unique)
    await page.getByTestId("workspace-create-confirm").click()
    await page.waitForURL(/\/workspaces\/[0-9a-f-]{36}/, { timeout: 20_000 })
    await assertHealthy(page, "workspace detail")
    const wsUrl = new URL(page.url())
    const wsBase = wsUrl.pathname.replace(/\/$/, "")

    // ── 2. Create a project via the WS-V2-13 atomic 5-step wizard ────────
    // The wizard mints the project + its agent in ONE POST, then shows the
    // bootstrap credential in-place (no redirect to a separate /onboard
    // route — that route was deleted). "Go to project →" navigates to home.
    await page.goto(`${wsBase}/projects/new`)
    await expect(page.getByTestId("project-wizard")).toBeVisible({ timeout: 15_000 })
    // Step 1 — basics.
    await page.getByTestId("project-name-input").fill(`Proj ${unique}`)
    const pSlug = page.getByTestId("project-slug-input")
    if (await pSlug.count()) await pSlug.fill(`proj-${unique}`)
    // Pick an archetype so the wizard can seed recommended add-ons (more
    // tabs become visible → broader coverage).
    const archetype = page.getByTestId("wizard-archetype-internal_copilot")
    if (await archetype.count()) {
      await archetype.click()
    } else {
      // Fall back to the first archetype tile if the id differs.
      await page.locator('[data-testid^="wizard-archetype-"]').first().click()
    }
    await page.getByTestId("wizard-step-1-next").click()
    // Step 2 — agent. Agent name defaults to `{slug}-agent`; only purpose +
    // framework are required to enable the Next button.
    await page.getByTestId("agent-purpose-input").fill("Nav-audit smoke agent")
    await page.getByTestId("agent-framework-select").selectOption("custom")
    await page.getByTestId("wizard-step-2-next").click()
    // Step 3 — add-ons (recommended defaults pre-seeded). Step 4 — confirm.
    await page.getByTestId("wizard-step-3-next").click()
    await page.getByTestId("wizard-create-project").click()
    // Step 5 — credential panel renders in-place after the single POST.
    await expect(page.getByTestId("wizard-create-credential")).toBeVisible({
      timeout: 20_000,
    })
    await page.screenshot({ path: `${SHOTS}/02-project-created.png`, fullPage: true })
    // "Go to project →" lands on the new project's home.
    await page.getByTestId("wizard-go-to-project").click()
    await page.waitForURL(/\/projects\/[0-9a-f-]{36}/, { timeout: 20_000 })
    await assertHealthy(page, "project after create")
    const pMatch = page.url().match(/\/projects\/([0-9a-f-]{36})/)
    expect(pMatch, "project id captured from URL").not.toBeNull()
    const projBase = `${wsBase}/projects/${pMatch![1]}`

    // ── 3. Every VISIBLE project nav item resolves (W6-T8: the sidebar) ─
    // The flat tab strip is gone; the W2 sidebar + sub-tab row render the
    // same `project-tab-*` ids. First a real click on Overview, then the
    // shared scope audit (sidebar walk, sub-tab rows, legacy ids, 1440px
    // no-horizontal-scroll) against the freshly created project.
    await page.goto(projBase)
    await expect(page.getByTestId("project-tab-overview")).toBeVisible({ timeout: 15_000 })
    await page.getByTestId("project-tab-overview").click()
    await page.waitForLoadState("domcontentloaded")
    await assertHealthy(page, "clicked project-tab-overview")
    expect(page.url(), "overview stays project-scoped").toContain(projBase)

    const projRes = await page.request.get(`/api/v1${projBase}`)
    const kind: ProjectKind = projRes.ok()
      ? (((await projRes.json()) as { kind?: ProjectKind | null }).kind ?? "agent")
      : "agent"
    const wsId = wsBase.split("/").pop() ?? ""
    await auditProjectScope(page, wsId, pMatch![1], kind)

    // Every project-tab-* link stays under the project base (never a flat
    // path). Add-ons is the documented exception (`/integrations` with a
    // scope query) and so is a disabled item, which links to Add-ons.
    await page.goto(projBase)
    await settle(page)
    const leaves = await page
      .locator('[data-testid="app-sidebar"] [data-testid^="project-tab-"]')
      .evaluateAll((els) =>
        els
          .map((e) => ({
            id: e.getAttribute("data-testid") ?? "",
            href: e.getAttribute("href") ?? "",
          }))
          .filter((l) => l.id && l.href),
      )
    expect(leaves.length, "project sidebar renders project-tab-* rows").toBeGreaterThan(0)
    for (const leaf of leaves) {
      const projectScoped = leaf.href.startsWith(projBase) || leaf.href.includes("/integrations")
      expect(projectScoped, `${leaf.id} (${leaf.href}) stays project-scoped`).toBe(true)
    }
    await page.screenshot({ path: `${SHOTS}/03-tabs-ok.png`, fullPage: true })

    // ── 4. Directly visit every module route (covers hidden-tab modules) ─
    for (const mod of PROJECT_MODULES) {
      await page.goto(`${projBase}${mod}`)
      await page.waitForLoadState("domcontentloaded")
      await assertHealthy(page, `module ${mod || "(root)"}`)
    }

    // ── 5. Intra-module buttons that were re-homed off flat paths ───────
    // Policies → Visual builder / Bulk import (admin-gated). The legacy
    // Proposals route was removed (superseded by Revisions; backend 410).
    await page.goto(`${projBase}/policies`)
    await assertHealthy(page, "policies page")
    for (const [label, expected] of [
      [/visual builder/i, `${projBase}/policies/builder`],
      [/bulk import/i, `${projBase}/policies/import`],
    ] as const) {
      await page.goto(`${projBase}/policies`)
      const link = page.getByRole("link", { name: label })
      if (await link.count()) {
        await link.first().click()
        await page.waitForLoadState("domcontentloaded")
        await assertHealthy(page, `policies → ${label}`)
        expect(page.url(), `policies ${label} target`).toContain(expected)
      }
    }

    // Alert Rules → "New rule" button → project-scoped /alert-rules/new.
    await page.goto(`${projBase}/alert-rules`)
    await assertHealthy(page, "alert-rules page")
    const newRule = page.getByTestId("new-rule-btn").or(
      page.getByTestId("empty-new-rule-btn"),
    )
    if (await newRule.count()) {
      await newRule.first().click()
      await page.waitForLoadState("domcontentloaded")
      await assertHealthy(page, "alert-rules → new rule")
      expect(page.url(), "new-rule target is project-scoped").toContain(
        `${projBase}/alert-rules/new`,
      )
    }
    await page.screenshot({ path: `${SHOTS}/04-intra-nav-ok.png`, fullPage: true })
  })
})
