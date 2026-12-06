/**
 * WS-V2-09c-phase-a Fix 2 — Top-space tighten.
 *
 * The validation script measured 84.8px of empty space above the
 * WorkspaceHeader at `/workspaces/{ws}`, and 279px of chrome before the
 * project audit content. The corrected nav model collapses both:
 *   - Workspace overview: WorkspaceHeader should sit near the viewport
 *     top (≤ 20px once the hydration-phase placeholder is eliminated).
 *   - Project module page (e.g. /audit): without the workspace chrome
 *     double-stack, the page content begins ≤ 120px.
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

test("workspace overview — WorkspaceHeader sits near viewport top", async ({
  page,
}) => {
  await page.goto("/workspaces/ws_acme")
  await expect(page.getByTestId("workspace-layout-shell")).toBeVisible({
    timeout: 15_000,
  })

  const headerTop = await page
    .getByTestId("workspace-header")
    .evaluate((el) => el.getBoundingClientRect().top)
  expect(headerTop, `WorkspaceHeader.y should be ≤ 20px (was ${headerTop})`).toBeLessThanOrEqual(
    20,
  )
})

test("project audit — content begins ≤ 120px from viewport top", async ({
  page,
}) => {
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // The audit page content body — find the first heading inside <main>
  // after the dockable top bar. The validation script uses `main h1` /
  // `main h2`; mirror that.
  const contentTop = await page.evaluate(() => {
    const el =
      document.querySelector("main h1") ?? document.querySelector("main h2")
    return el ? el.getBoundingClientRect().top : null
  })
  expect(
    contentTop,
    `Project audit content should begin ≤ 120px (was ${contentTop})`,
  ).not.toBeNull()
  expect(contentTop!).toBeLessThanOrEqual(120)
})
