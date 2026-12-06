import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * WS-22 — Workspace shell Playwright smokes.
 *
 * Asserts that the new route tree renders and the top-nav switcher
 * conditionally mounts. Live WS-07 / WS-08 / WS-11 backend routes are
 * NOT required — `page.route()` below stubs them.
 *
 * Once the live routes ship, the bespoke `page.route()` calls below can
 * be migrated into `helpers/api-mock.ts` and re-used by other suites.
 */

const FIXTURE_WORKSPACES = [
  {
    workspace_id: "ws_acme",
    name: "Acme",
    slug: "acme",
    description: "Customer-facing copilots",
    cascade_tenant_admins: true,
    project_count: 1,
    member_count: 3,
    my_role: "WorkspaceOwner",
    created_at: "2026-05-20T00:00:00Z",
    updated_at: "2026-05-20T00:00:00Z",
    deleted_at: null,
  },
  {
    workspace_id: "ws_atlas",
    name: "Atlas",
    slug: "atlas",
    cascade_tenant_admins: false,
    project_count: 0,
    member_count: 2,
    my_role: "WorkspaceEditor",
    created_at: "2026-05-20T00:00:00Z",
    updated_at: "2026-05-20T00:00:00Z",
    deleted_at: null,
  },
]

async function stubWorkspaceRoutes(page: import("@playwright/test").Page, opts: { empty?: boolean } = {}) {
  const workspaces = opts.empty ? [] : FIXTURE_WORKSPACES
  await page.route("**/api/v1/workspaces**", (route) => {
    const url = new URL(route.request().url())
    // GET /workspaces/{wsId}
    const match = url.pathname.match(/\/api\/v1\/workspaces\/([^/]+)\/?$/)
    if (match) {
      const ws = workspaces.find((w) => w.workspace_id === match[1] || w.slug === match[1])
      if (!ws) {
        route.fulfill({ status: 404, contentType: "application/json", body: JSON.stringify({ error: "not found" }) })
        return
      }
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(ws) })
      return
    }
    // GET /workspaces/{wsId}/projects
    const projMatch = url.pathname.match(/\/api\/v1\/workspaces\/([^/]+)\/projects\/?$/)
    if (projMatch) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ projects: [] }) })
      return
    }
    // GET /workspaces?...
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ workspaces }),
    })
  })
  await page.route("**/api/v1/addons/effective/**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        project_id: "prj_stub",
        workspace_id: "ws_acme",
        tenant_id: "tnt_demo",
        addons: {},
      }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
})

test("workspaces — empty state renders without auth crash", async ({ page }) => {
  await stubWorkspaceRoutes(page, { empty: true })
  await page.goto("/workspaces")
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Workspaces")
  await expect(page.getByText("No workspaces yet")).toBeVisible()
  await expect(page.getByTestId("workspaces-empty-create-cta")).toBeVisible()
})

test("workspaces — grid renders one card per workspace", async ({ page }) => {
  await stubWorkspaceRoutes(page)
  await page.goto("/workspaces")
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("workspace-card-acme")).toBeVisible()
  await expect(page.getByTestId("workspace-card-atlas")).toBeVisible()
  // Cards link to the detail route
  await expect(page.getByTestId("workspace-card-acme")).toHaveAttribute(
    "href",
    "/workspaces/ws_acme",
  )
})

test("workspace switcher — trigger appears inside a workspace", async ({ page }) => {
  await stubWorkspaceRoutes(page)
  await page.goto("/workspaces/ws_acme")
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("workspace-switcher-trigger")).toBeVisible()
})

// WS-30a: legacy-URL probe removed. The original test asserted the workspace
// switcher was ABSENT on /agents (a legacy route). Post-WS-30, /agents 307-
// redirects to /workspaces, which DOES render the switcher — the assertion
// would flip. There is no remaining legacy non-workspace URL in v1 to probe
// against; the test's intent (proving legacy routes don't render the switcher)
// is moot after the IA migration.

test("workspace switcher — popover lists workspaces and footer rows", async ({ page }) => {
  await stubWorkspaceRoutes(page)
  await page.goto("/workspaces/ws_acme")
  await page.waitForLoadState("networkidle")
  await page.getByTestId("workspace-switcher-trigger").click()
  await expect(page.getByTestId("workspace-switcher-item-acme")).toBeVisible()
  await expect(page.getByTestId("workspace-switcher-item-atlas")).toBeVisible()
  await expect(page.getByTestId("workspace-switcher-create")).toBeVisible()
  await expect(page.getByTestId("workspace-switcher-browse-all")).toBeVisible()
})

test("dashboard root redirects to /workspaces", async ({ page }) => {
  await stubWorkspaceRoutes(page, { empty: true })
  const response = await page.goto("/")
  // Either a server-side 307 redirect or a client-side push lands here.
  await page.waitForURL(/\/workspaces$/, { timeout: 5_000 })
  expect(page.url()).toMatch(/\/workspaces$/)
  // `response` is consumed by Playwright; just assert it exists.
  expect(response).not.toBeNull()
})
