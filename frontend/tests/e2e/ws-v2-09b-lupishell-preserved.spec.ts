/**
 * WS-V2-09b (updated in W2-T2) — LupiShell is preserved at every dashboard
 * scope, and the sidebar is always visible.
 *
 * Smoke-tests that `<LupiShell/>` mounts on tenant, workspace and project
 * routes, that the always-visible sidebar (`app-sidebar`) renders the
 * scope's nav from the one nav config (legacy `*-tab-*` test-ids resolve on
 * it), and that the retired chrome (the WS-V2-09 `<TopNav/>`, the floating
 * `DockableTopBar`) is gone.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const STUB_WS = "11111111-1111-1111-1111-111111111111"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  await page.setViewportSize({ width: 1440, height: 900 })
})

test("LupiShell mounts at /tenant with the tenant nav in the sidebar — no DockableTopBar, no top-nav", async ({
  page,
}) => {
  await page.goto("/tenant")
  await expect(page.getByTestId("lupi-shell")).toBeVisible({ timeout: 15_000 })
  const sidebar = page.getByTestId("app-sidebar")
  await expect(sidebar).toBeVisible()
  await expect(sidebar.getByTestId("tenant-tab-overview")).toBeVisible()
  await expect(sidebar.getByTestId("sidebar-scope-tenant")).toBeVisible()
  await expect(page.getByTestId("dockable-top-bar-workspace")).toHaveCount(0)
  await expect(page.getByTestId("dockable-top-bar-project")).toHaveCount(0)
  await expect(page.getByTestId("top-nav")).toHaveCount(0)
})

test("LupiShell mounts at workspace scope with the workspace nav in the sidebar", async ({
  page,
}) => {
  await page.route(`**/api/v1/workspaces/${STUB_WS}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: STUB_WS,
        name: "Acme",
        slug: "acme",
        description: "Test workspace",
        cascade_tenant_admins: false,
        project_count: 0,
        member_count: 1,
        my_role: "WorkspaceAdmin",
      }),
    })
  })
  await page.goto(`/workspaces/${STUB_WS}`)
  await expect(page.getByTestId("lupi-shell")).toBeVisible({ timeout: 15_000 })
  const sidebar = page.getByTestId("app-sidebar")
  await expect(sidebar).toBeVisible()
  await expect(sidebar.getByTestId("workspace-tab-overview")).toBeVisible()
  await expect(sidebar.getByTestId("sidebar-scope-workspace")).toContainText("Acme")
  await expect(page.getByTestId("dockable-top-bar-workspace")).toHaveCount(0)
  await expect(page.getByTestId("top-nav")).toHaveCount(0)
})

test("LupiShell mounts at project scope with the project nav in the sidebar (no tenant links)", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("lupi-shell")).toBeVisible({ timeout: 15_000 })
  const sidebar = page.getByTestId("app-sidebar")
  await expect(sidebar).toBeVisible()
  await expect(sidebar.getByTestId("project-tab-overview")).toBeVisible()
  await expect(sidebar.getByTestId("project-tab-overview")).toHaveAttribute("aria-current", "page")
  await expect(sidebar.getByTestId("tenant-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("dockable-top-bar-project")).toHaveCount(0)
  await expect(page.getByTestId("top-nav")).toHaveCount(0)
})

test("LupiShell carries the expanded/collapsed mode marker and ⌘B never hides the sidebar", async ({
  page,
}) => {
  await page.goto("/tenant")
  const shell = page.getByTestId("lupi-shell")
  await expect(shell).toBeVisible({ timeout: 15_000 })
  const mode = await shell.getAttribute("data-mode")
  expect(["expanded", "collapsed"]).toContain(mode)

  // Fresh storage at 1440px → expanded.
  await expect(page.getByTestId("app-sidebar")).toHaveAttribute("data-mode", "expanded")
  await page.keyboard.press("ControlOrMeta+b")
  await expect(page.getByTestId("app-sidebar")).toHaveAttribute("data-mode", "collapsed")
  await expect(page.getByTestId("app-sidebar")).toBeVisible()
  await expect(page.getByTestId("app-sidebar").getByTestId("tenant-tab-overview")).toBeVisible()
})
