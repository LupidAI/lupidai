/**
 * WS-V2-09b — Workspace tab-strip e2e (wrapped in DockableTopBar).
 *
 * The `<WorkspaceTabStrip/>` now renders inside a `<DockableTopBar/>` at
 * workspace scope. The strip carries 4 tabs:
 *
 *   Overview │ Members │ Access │ Settings
 *
 * (`Projects` is dropped — Overview IS the project grid.) The DockableTopBar
 * adds dock/undock state, `Cmd+\` toggle, and a breadcrumb row below.
 *
 *   - `workspace-tab-strip`         strip container
 *   - `workspace-tab-<id>`          per-tab link
 *   - `dockable-top-bar-workspace`  parent dockable container
 *   - `dockable-top-bar-docked`     pinned row when mode === "docked"
 *   - `dockable-top-bar-toggle`     dock/undock chevron
 *
 * Gating mirrors `components/workspace-tab-strip.tsx`:
 *   - Overview / Members / Access → `WorkspaceRead`
 *   - Settings                    → `WorkspaceSettingsWrite`
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin, mockAuthAsViewer } from "./helpers/api-mock"

const STUB_WS = "11111111-1111-1111-1111-111111111111"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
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
})

test("workspace-tab-strip — DockableTopBar mounts in docked mode by default", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto(`/workspaces/${STUB_WS}`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("workspace-tab-overview")).toHaveAttribute(
    "data-mode",
    "docked",
  )
  await expect(page.getByTestId("dockable-top-bar-docked")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible()
})

test("workspace-tab-strip — admin sees Overview / Members / Access / Settings", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto(`/workspaces/${STUB_WS}`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  for (const id of [
    "workspace-tab-overview",
    "workspace-tab-members",
    "workspace-tab-access",
    "workspace-tab-settings",
  ]) {
    await expect(page.getByTestId(id)).toBeVisible()
  }
  // The dropped "Projects" tab must not exist.
  await expect(page.getByTestId("workspace-tab-projects")).toHaveCount(0)
})

test("workspace-tab-strip — viewer sees read-only tabs, no settings", async ({
  page,
}) => {
  await mockAuthAsViewer(page)
  await page.goto(`/workspaces/${STUB_WS}`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-members")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-access")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-settings")).toHaveCount(0)
})

test("workspace-tab-strip — settings route lights up its tab", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto(`/workspaces/${STUB_WS}/settings`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("workspace-tab-settings")).toHaveAttribute(
    "aria-current",
    "page",
  )
})
