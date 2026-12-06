/**
 * WS-V2-09b — Workspace tab strip (4 tabs, wrapped in DockableTopBar).
 *
 * Tabs: Overview │ Members │ Access │ Settings.
 *
 * Gating mirrors `components/workspace-tab-strip.tsx`:
 *   - Overview / Members / Access → `WorkspaceRead`
 *   - Settings                    → `WorkspaceSettingsWrite`
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin, mockAuthAsViewer } from "./helpers/api-mock"

const WS = "22222222-2222-2222-2222-222222222222"

async function stubWorkspace(page: import("@playwright/test").Page) {
  await page.route(`**/api/v1/workspaces/${WS}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: WS,
        name: "Prod",
        slug: "prod",
        description: "Production workspace",
        cascade_tenant_admins: false,
        project_count: 2,
        member_count: 4,
        my_role: "WorkspaceAdmin",
      }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await stubWorkspace(page)
})

test("workspace tabs — admin sees exactly 4 tabs (Projects dropped)", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto(`/workspaces/${WS}`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  for (const tab of ["overview", "members", "access", "settings"]) {
    await expect(page.getByTestId(`workspace-tab-${tab}`)).toBeVisible()
  }
  // Projects tab must not exist (Overview IS the project grid).
  await expect(page.getByTestId("workspace-tab-projects")).toHaveCount(0)
})

test("workspace tabs — viewer hides Settings", async ({ page }) => {
  await mockAuthAsViewer(page)
  await page.goto(`/workspaces/${WS}`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-members")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-access")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-settings")).toHaveCount(0)
})

test("workspace tabs — Members route lights its tab; Overview matches exactly", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto(`/workspaces/${WS}/members`)
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("workspace-tab-members")).toHaveAttribute(
    "aria-current",
    "page",
  )
  // Overview is the bare index — not active on the nested /members route.
  await expect(page.getByTestId("workspace-tab-overview")).not.toHaveAttribute(
    "aria-current",
    "page",
  )
})
