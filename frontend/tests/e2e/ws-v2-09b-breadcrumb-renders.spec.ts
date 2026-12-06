/**
 * WS-V2-09b / WS-V2-09c-phase-a / WS-V2-09d-phase-a — Breadcrumb assertions
 * INVERTED.
 *
 * WS-V2-09d-phase-a Fix 3 (FQ-final.2/3) deleted the breadcrumb row below
 * the DockableTopBar entirely. Sub-route crumbs now render INSIDE the
 * workspace switcher's inline crumb chain (top-chrome row), not below the
 * tab strip.
 *
 * Assertions:
 *   - `dockable-top-bar-breadcrumb-row` is NEVER in the DOM at any scope.
 *   - At project scope, the inline crumb chain inside the workspace
 *     switcher contains the project-slug as a current segment.
 *   - At a sub-route (e.g. `/audit/event/abc123def456`), the sub-route
 *     crumbs render inside the workspace-switcher pill (no separate
 *     breadcrumb row).
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

// W2-T5 (UX overhaul): the DockableTopBar and the project/workspace/tenant tab
// strips were retired (UX plan §3a); navigation is the always-visible sidebar
// plus the SectionTabs sub-tab row. This spec asserted the retired chrome and
// needs a rewrite against the new ids (see section-tabs.test.tsx for the map).
test.skip(true, "retired chrome (W2-T5) — rewrite against sidebar + SectionTabs")

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("breadcrumb row — NEVER rendered at project root (the row is gone)", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  // The legacy breadcrumb row testid is gone everywhere.
  await expect(page.getByTestId("dockable-top-bar-breadcrumb-row")).toHaveCount(0)
  await expect(page.getByTestId("dockable-top-bar-breadcrumb")).toHaveCount(0)
})

test("breadcrumb row — NEVER rendered at a module root either", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("dockable-top-bar-breadcrumb-row")).toHaveCount(0)
  await expect(page.getByTestId("dockable-top-bar-breadcrumb")).toHaveCount(0)
})

test("inline crumb — project-slug visible inside the workspace switcher", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  // The inline crumb chain inside the switcher carries the project segment.
  const projectCrumb = page.getByTestId("workspace-switcher-crumb-project")
  await expect(projectCrumb).toBeVisible()
})

test("inline sub-route crumbs render inside the workspace switcher (not below)", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/audit/event/abc123def456"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })
  // No old breadcrumb row.
  await expect(page.getByTestId("dockable-top-bar-breadcrumb-row")).toHaveCount(0)
  // Sub-route crumbs inside the switcher pill.
  const switcher = page.getByTestId("workspace-switcher")
  await expect(switcher).toContainText(/event/i)
})
