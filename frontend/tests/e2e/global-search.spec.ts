import { test, expect, Page } from "@playwright/test"
import { mockApi, mockProjectShell, projectUrl } from "./helpers/api-mock"

/**
 * WS-26 — global cross-workspace search inside the existing CommandPalette.
 *
 * The palette is mounted by the dashboard layout, so the spec lands on a
 * project-scoped route (via `projectUrl`) to ensure the layout renders.
 * Each test stubs `/api/v1/search` precisely; the smoke mocks from
 * `mockApi()` cover every other dashboard query so the layout renders
 * without errors.
 */

const WS_ACME = {
  workspace_id: "ws_acme",
  name: "Acme",
  slug: "acme",
  tenant_id: "tnt_demo",
  my_role: "WorkspaceOwner",
}

const PROJECT_CHATBOT = {
  project_id: "prj_chatbot",
  name: "Support Chatbot",
  workspace_id: "ws_acme",
  archetype: "internal_copilot",
  agent_id: null,
  my_role: "ProjectEditor",
}

const PROJECT_RESEARCH = {
  project_id: "prj_research",
  name: "Research Copilot",
  workspace_id: "ws_acme",
  archetype: "permission_aware_graph",
  agent_id: null,
  my_role: "ProjectEditor",
}

const AGENT_ALICE = {
  agent_id: "agt_alice",
  name: "Alice",
  project_id: "prj_chatbot",
  workspace_id: "ws_acme",
}

async function openPalette(page: Page) {
  // Programmatically dispatch ⌘K via window.dispatchEvent — the same path
  // CommandPaletteTrigger uses. Keeps the spec OS-agnostic (no Meta vs
  // Control branching).
  await page.evaluate(() => {
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "k", metaKey: true, bubbles: true }),
    )
  })
  await expect(page.locator("[data-testid='command-palette']")).toBeVisible({
    timeout: 5000,
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockProjectShell(page)
})

test("global search — Cmd+K opens the palette", async ({ page }) => {
  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")

  // Default: not visible (no static `[data-testid='command-palette']`
  // until the keydown handler flips `open`).
  await expect(page.locator("[data-testid='command-palette']")).toHaveCount(0)

  await openPalette(page)
})

test("global search — static nav entries still render at empty query", async ({
  page,
}) => {
  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")

  await openPalette(page)

  // At least one of the pre-existing static ENTRIES must be visible.
  // "Audit Log" is a stable, role-unguarded entry from the existing
  // ENTRIES array at command-palette.tsx:35.
  await expect(page.getByText("Audit Log", { exact: true }).first()).toBeVisible()
})

test("global search — query < 2 chars: no /search API call", async ({
  page,
}) => {
  let searchCalls = 0
  await page.route("**/api/v1/search**", (route) => {
    searchCalls += 1
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ query: "", results: {}, total: 0 }),
    })
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await openPalette(page)

  // Type a single character; the query is `enabled` only at ≥ 2 chars.
  await page.locator("[data-testid='command-palette'] input").fill("a")
  // Give React + TanStack Query plenty of time to fire if it were going to.
  await page.waitForTimeout(500)

  expect(searchCalls).toBe(0)
})

test("global search — query ≥ 2 chars fires /search with limit=8", async ({
  page,
}) => {
  let lastQuery = ""
  let lastLimit = ""
  let calls = 0
  await page.route("**/api/v1/search**", (route) => {
    calls += 1
    const url = new URL(route.request().url())
    lastQuery = url.searchParams.get("q") ?? ""
    lastLimit = url.searchParams.get("limit") ?? ""
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        query: lastQuery,
        results: { workspaces: [WS_ACME] },
        total: 1,
      }),
    })
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await openPalette(page)

  await page.locator("[data-testid='command-palette'] input").fill("acme")

  await expect(
    page.locator("[data-testid='global-search-workspace-acme']"),
  ).toBeVisible({ timeout: 5000 })

  expect(calls).toBeGreaterThan(0)
  expect(lastQuery).toBe("acme")
  // Spec §5 §`useQuery`: the palette requests `limit=8` per group.
  expect(lastLimit).toBe("8")
})

test("global search — result groups render (workspaces + projects + agents)", async ({
  page,
}) => {
  await page.route("**/api/v1/search**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        query: "ac",
        results: {
          workspaces: [WS_ACME],
          projects: [PROJECT_CHATBOT, PROJECT_RESEARCH],
          agents: [AGENT_ALICE],
        },
        total: 4,
      }),
    })
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await openPalette(page)
  await page.locator("[data-testid='command-palette'] input").fill("ac")

  await expect(page.locator("[data-testid='global-search-section']")).toBeVisible({
    timeout: 5000,
  })

  await expect(
    page.locator("[data-testid='global-search-workspace-acme']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='global-search-project-prj_chatbot']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='global-search-project-prj_research']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='global-search-agent-agt_alice']"),
  ).toBeVisible()

  // Section headers
  await expect(page.getByText("Workspaces", { exact: true })).toBeVisible()
  await expect(page.getByText("Projects", { exact: true })).toBeVisible()
  await expect(page.getByText("Agents", { exact: true })).toBeVisible()
})

test("global search — clicking a workspace result navigates + closes palette", async ({
  page,
}) => {
  await page.route("**/api/v1/search**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        query: "acme",
        results: { workspaces: [WS_ACME] },
        total: 1,
      }),
    })
  })

  // The destination URL `/workspaces/ws_acme` is intercepted by the
  // workspace shell — stub it so we don't render an unstubbed page.
  await page.route("**/api/v1/workspaces/ws_acme**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(WS_ACME),
    })
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await openPalette(page)
  await page.locator("[data-testid='command-palette'] input").fill("acme")

  const wsBtn = page.locator("[data-testid='global-search-workspace-acme']")
  await expect(wsBtn).toBeVisible({ timeout: 5000 })

  await wsBtn.click()

  await expect(page).toHaveURL(/\/workspaces\/ws_acme/, { timeout: 5000 })
  await expect(page.locator("[data-testid='command-palette']")).toHaveCount(0)
})

test("global search — empty result renders 'No results' message", async ({
  page,
}) => {
  await page.route("**/api/v1/search**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ query: "zzz", results: {}, total: 0 }),
    })
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await openPalette(page)
  await page.locator("[data-testid='command-palette'] input").fill("zzz")

  await expect(page.locator("[data-testid='global-search-section']")).toBeVisible({
    timeout: 5000,
  })
  await expect(
    page.locator("[data-testid='global-search-section']").getByText(/No results for/i),
  ).toBeVisible()
})

test("global search — agent_user without workspace_id renders disabled", async ({
  page,
}) => {
  await page.route("**/api/v1/search**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        query: "alice",
        results: {
          agent_users: [
            {
              agent_user_id: "usr_alice",
              canonical_user_id: "alice@example.com",
              agent_id: "agt_alice",
              project_id: "prj_chatbot",
              // workspace_id omitted on purpose — WS-12 contract gap.
            },
          ],
        },
        total: 1,
      }),
    })
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await openPalette(page)
  await page.locator("[data-testid='command-palette'] input").fill("alice")

  const userBtn = page.locator("[data-testid='global-search-user-usr_alice']")
  await expect(userBtn).toBeVisible({ timeout: 5000 })
  await expect(userBtn).toBeDisabled()
})
