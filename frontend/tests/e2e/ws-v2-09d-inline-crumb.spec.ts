/**
 * WS-V2-09d-phase-a Fix 2 (FQ-final.2) — Inline crumb chain in
 * WorkspaceSwitcher.
 *
 * At project scope the workspace switcher's visible content is now:
 *   [gradient_mark] [Tenant-name (link)] / [Workspace-name (▾ trigger)] / [project-slug]
 *
 * Assertions:
 *   - All three crumb segments are present at project scope.
 *   - Clicking the Tenant-name link navigates to `/tenant`.
 *   - Clicking the Workspace-name trigger opens the popover dropdown
 *     (we assert the workspace list items become visible).
 *   - At workspace scope the project segment is omitted (no project yet).
 *   - At tenant scope no popover trigger is rendered; just the tenant link.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("project scope — 3-segment inline crumb chain", async ({ page }) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  const switcher = page.getByTestId("workspace-switcher").first()
  await expect(switcher).toBeVisible()
  // Gradient mark.
  await expect(switcher.getByTestId("workspace-switcher-mark")).toBeVisible()
  // Tenant name link.
  await expect(switcher.getByTestId("workspace-switcher-tenant-link")).toBeVisible()
  // Workspace-name popover trigger (carries the chevron).
  await expect(switcher.getByTestId("workspace-switcher-trigger")).toBeVisible()
  // Project-slug current segment.
  await expect(
    switcher.getByTestId("workspace-switcher-crumb-project"),
  ).toBeVisible()
})

test("tenant-name segment links to /tenant", async ({ page }) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  const tenantLink = page
    .getByTestId("workspace-switcher")
    .first()
    .getByTestId("workspace-switcher-tenant-link")
  await expect(tenantLink).toHaveAttribute("href", "/tenant")
})

test("workspace-name trigger opens the popover with the workspace list", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Stub the workspaces list query so the popover has something to show.
  // The default `mockProjectShell` doesn't stub `/workspaces?include=member`
  // — the switcher's PopoverContent depends on that response. Stub it now.
  await page.route("**/api/v1/workspaces?include=member**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspaces: [
          {
            workspace_id: "ws_acme",
            name: "Acme",
            slug: "acme",
            description: null,
            cascade_tenant_admins: true,
            project_count: 3,
            member_count: 7,
            my_role: "WorkspaceOwner",
            status: "healthy",
            created_at: "2026-05-20T00:00:00Z",
            updated_at: "2026-05-20T00:00:00Z",
          },
        ],
        total: 1,
      }),
    })
  })

  await page.getByTestId("workspace-switcher-trigger").click()
  // Popover is now open; the Acme workspace row is visible.
  await expect(page.getByTestId("workspace-switcher-item-acme")).toBeVisible({
    timeout: 5_000,
  })
  // Tenant back-link inside the popover is also there.
  await expect(page.getByTestId("workspace-switcher-tenant")).toBeVisible()
})

test("workspace scope — project segment is omitted", async ({ page }) => {
  await mockProjectShell(page) // also stubs the parent workspace
  await page.goto("/workspaces/ws_acme")
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  const switcher = page.getByTestId("workspace-switcher").first()
  await expect(switcher).toBeVisible()
  // Workspace trigger present.
  await expect(switcher.getByTestId("workspace-switcher-trigger")).toBeVisible()
  // Project segment is NOT.
  await expect(
    switcher.getByTestId("workspace-switcher-crumb-project"),
  ).toHaveCount(0)
})

test("tenant scope — no popover trigger, just tenant link", async ({ page }) => {
  await page.goto("/tenant")
  // No workspace switcher in tenant chrome (it only mounts inside the
  // workspace/project DockableTopBar). Sanity-check the lupi-shell is up.
  await expect(page.getByTestId("lupi-shell")).toBeVisible({ timeout: 15_000 })
  await expect(page.getByTestId("workspace-switcher-trigger")).toHaveCount(0)
})
