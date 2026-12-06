/**
 * WS-V2-09c-phase-a Fix 1 — Suppress workspace chrome at project scope.
 *
 * The corrected nav model (§2.1 of WORKSPACES_FRONTEND_REWORK_V2.md):
 * inside a project, the WorkspaceHeader + WorkspaceTabStrip MUST NOT
 * render — the project layout already owns DockableTopBar + the project
 * tab strip. Rendering both would double-stack the chrome.
 *
 * Assertions:
 *   - At `/workspaces/{ws}/projects/{p}`, neither `workspace-header`
 *     nor `workspace-tab-strip` is in the DOM.
 *   - At `/workspaces/{ws}` (workspace overview), both ARE in the DOM.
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
  await mockProjectShell(page)
})

test("project scope — workspace chrome is suppressed", async ({ page }) => {
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Workspace chrome is NOT rendered at project scope.
  await expect(page.getByTestId("workspace-header")).toHaveCount(0)
  await expect(page.getByTestId("workspace-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("workspace-layout-shell")).toHaveCount(0)

  // Project chrome IS rendered.
  await expect(page.getByTestId("project-tab-overview")).toBeVisible()
})

test("workspace overview — workspace chrome IS rendered", async ({ page }) => {
  // Visit the workspace overview directly. The project shell stubs are
  // still active but unused here; the workspace record is what matters.
  await page.goto("/workspaces/ws_acme")
  await expect(page.getByTestId("workspace-layout-shell")).toBeVisible({
    timeout: 15_000,
  })

  await expect(page.getByTestId("workspace-header")).toBeVisible()
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible()

  // Project tab strip is NOT in the DOM at workspace scope.
  await expect(page.getByTestId("project-tab-overview")).toHaveCount(0)
})
