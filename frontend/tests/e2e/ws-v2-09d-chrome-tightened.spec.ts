/**
 * WS-V2-09d-phase-a Fix 5 — Chrome height tightening.
 *
 * Pre-α the docked chrome stack at project scope was:
 *   - Tab strip row (h-12 = 48px)
 *   - Breadcrumb row below (~37px)
 *   ≈ 85px before the page header at project scope; ~174px before content
 *   on `/audit` once you stack the workspace-header above.
 *
 * Post-α the docked chrome at project scope is two rows:
 *   - Top chrome (h-12 = 48px) hosting the WorkspaceSwitcher inline crumb.
 *   - Tab strip (h-11 = 44px)
 *   Breadcrumb row deleted.
 *   ≈ 92px combined, ≤ 110px before content (target from the spec).
 *
 * Assertions:
 *   - The two chrome rows exist at project scope (top-chrome-project,
 *     docked tab strip).
 *   - The bottom of the tab strip is ≤ 110px from viewport top.
 *   - The legacy breadcrumb row testid is gone.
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

test("project chrome — two rows, total height ≤ 110px from viewport top", async ({
  page,
}) => {
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Top chrome (h-12).
  const topChrome = page.getByTestId("dockable-top-bar-top-chrome-project")
  await expect(topChrome).toBeVisible()

  // Tab strip row (h-11).
  const tabStripRow = page.getByTestId("dockable-top-bar-docked")
  await expect(tabStripRow).toBeVisible()

  // Combined chrome (top of top-chrome → bottom of tab strip) ≤ 110px.
  const measure = await tabStripRow.evaluate((el) => el.getBoundingClientRect())
  expect(measure.bottom).toBeLessThanOrEqual(110)

  // Top chrome is the canonical h-12 (48px).
  const topRect = await topChrome.evaluate((el) => el.getBoundingClientRect())
  expect(topRect.height).toBeGreaterThanOrEqual(46)
  expect(topRect.height).toBeLessThanOrEqual(50)

  // Tab strip row is the canonical h-11 (44px).
  expect(measure.height).toBeGreaterThanOrEqual(42)
  expect(measure.height).toBeLessThanOrEqual(46)
})

test("project chrome — legacy breadcrumb row testid is gone", async ({ page }) => {
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  await expect(page.getByTestId("dockable-top-bar-breadcrumb-row")).toHaveCount(0)
  await expect(page.getByTestId("dockable-top-bar-breadcrumb")).toHaveCount(0)
})
