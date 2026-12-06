/**
 * WS-V2-09b / WS-V2-12 — Project tab-strip e2e (flat 16 tabs, no dropdowns).
 *
 * The `<ProjectTabStrip/>` renders inside a `<DockableTopBar/>` at project
 * scope. All 16 tabs live in a single flat row, separated by 4 visual
 * group hairlines:
 *
 *   Overview │ Audit · Alerts · Rules · Sessions · Users
 *           │ Policies · HITL · Vault · Keys
 *           │ MCP · Servers
 *           │ Integ. · Members · Access · Settings
 *
 * Selectors:
 *   - `project-tab-strip`            strip container
 *   - `project-tab-<id>`             flat tab (always-on, no dropdown nesting)
 *   - `group-separator`              hairline between groups
 *   - `dockable-top-bar-project`     parent dockable container
 *
 * The previous WS-V2-12 grouped-dropdown design (`project-group-<id>`) is
 * gone — those testids must NOT appear.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const STRIP = "[data-testid='lupi-shell']"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("project-tab-strip — mounts inside DockableTopBar on project root", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 10_000,
  })
  await expect(page.locator(STRIP)).toBeVisible()
  await expect(page.getByTestId("project-tab-overview")).toBeVisible()
})

test("project-tab-strip — renders kind-aware flat tabs + 4 group separators on endpoint project", async ({
  page,
}) => {
  // WS-MC-FE-02 — the full 5-cluster strip (incl. the endpoint-only
  // Connect cluster) only appears for endpoint projects. SDK projects
  // see 4 clusters; endpoint projects see 5.
  await mockProjectShell(page, { kind: "endpoint" })
  await page.goto(projectUrl("/"))
  await expect(page.locator(STRIP)).toBeVisible({ timeout: 10_000 })

  const expected = [
    "overview",
    "devices",
    "audit",
    "alerts",
    "alert-rules",
    "sessions",
    "users",
    "policies",
    "hitl",
    "mcp",
    "mcp-servers",
    "integrations",
    "members",
    "access",
    "settings",
  ]
  for (const id of expected) {
    await expect(page.getByTestId(`project-tab-${id}`)).toBeVisible()
  }
  // 4 separators between the 5 groups (standalone Overview+Devices /
  // Observe / Govern / Connect / Admin).
  await expect(page.getByTestId("group-separator")).toHaveCount(4)
  // Regression guard — no dropdown triggers from the old design.
  for (const group of ["observe", "govern", "connect", "admin"]) {
    await expect(page.getByTestId(`project-group-${group}`)).toHaveCount(0)
  }
})

test("project-tab-strip — addon gating hides the Connect tabs and their leading separator", async ({
  page,
}) => {
  // WS-MC-FE-02 — MCP tabs are endpoint-only (allowed_kinds=["endpoint"])
  // so this scenario exercises the *endpoint* project with the gateway
  // add-on disabled. On an SDK project the connect cluster is hidden by
  // kind, not by add-on; that's covered by the new kind-aware spec.
  await mockProjectShell(page, {
    kind: "endpoint",
    addons: { "addon.enforcement.mcp-gateway": false },
  })
  await page.goto(projectUrl("/"))
  await expect(page.locator(STRIP)).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId("project-tab-mcp")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-mcp-servers")).toHaveCount(0)
  // Always-on tabs survive.
  await expect(page.getByTestId("project-tab-policies")).toBeVisible()
  await expect(page.getByTestId("project-tab-settings")).toBeVisible()
  // With one entire group gated out we expect 3 separators, not 4.
  await expect(page.getByTestId("group-separator")).toHaveCount(3)
})

test("project-tab-strip — disabling audit.core hides observe tabs but keeps alerts", async ({
  page,
}) => {
  await mockProjectShell(page, {
    addons: {
      "addon.audit.core": false,
      "addon.detection.alerts": true,
    },
  })
  await page.goto(projectUrl("/"))
  await expect(page.locator(STRIP)).toBeVisible({ timeout: 10_000 })
  // audit.core-backed tabs hidden.
  await expect(page.getByTestId("project-tab-audit")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-sessions")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-users")).toHaveCount(0)
  // detection.alerts-backed tabs visible.
  await expect(page.getByTestId("project-tab-alerts")).toBeVisible()
  await expect(page.getByTestId("project-tab-alert-rules")).toBeVisible()
})

test("project-tab-strip — active tab carries aria-current on its subroute", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/audit"))
  await expect(page.locator(STRIP)).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId("project-tab-audit")).toHaveAttribute(
    "aria-current",
    "page",
  )
  // Overview is NOT active when on a subroute.
  await expect(page.getByTestId("project-tab-overview")).not.toHaveAttribute(
    "aria-current",
    "page",
  )
})
