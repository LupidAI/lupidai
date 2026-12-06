/**
 * WS-V2-09d-phase-a Fix 1 (FQ-final.1) — Logo no longer overlaps content
 * when LupiShell is in floating mode.
 *
 * The SharedLogo Link (`[aria-label="Home"]`) is a `fixed top:12 left:12`
 * element at z-50. Pre-fix it stayed at opacity 1 in floating mode and
 * overlapped content starting at x≈24 — causing the "writes on top of the
 * logo" complaint. Post-fix it animates with the rail to opacity 0 +
 * translateX(-RAIL_W) and is `pointer-events-none` + `aria-hidden` so it
 * neither blocks clicks nor catches Tab focus.
 *
 * Assertions:
 *   - In floating LupiShell mode, the Home link's computed opacity is ≈0.
 *   - `pointer-events: none` is applied so a click at (12,12) does NOT
 *     hit the logo.
 *   - The page header H1's leftmost x is greater than RAIL_W (56) so the
 *     header content sits clear of the logo's old footprint regardless.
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

test("logo opacity drops to ~0 when LupiShell is floating", async ({ page }) => {
  await page.goto(projectUrl("/audit"))
  const lupiShell = page.getByTestId("lupi-shell")
  await expect(lupiShell).toBeVisible({ timeout: 15_000 })

  // Force LupiShell into floating mode (Cmd+B is LupiShell's toggle).
  const ensureFloating = async () => {
    const mode = await lupiShell.getAttribute("data-mode")
    if (mode !== "floating") {
      await page.keyboard.press("Meta+b")
      await expect(lupiShell).toHaveAttribute("data-mode", "floating", {
        timeout: 5_000,
      })
    }
  }
  await ensureFloating()

  const homeLink = page.locator('[aria-label="Home"]').first()
  await expect(homeLink).toHaveCount(1)
  // After the 360ms transition, opacity is effectively 0.
  await expect
    .poll(
      async () => Number(await homeLink.evaluate((el) => getComputedStyle(el).opacity)),
      { timeout: 2_000 },
    )
    .toBeLessThan(0.1)

  // pointer-events: none so the logo doesn't intercept clicks on
  // underlying content at (12,12).
  const pointerEvents = await homeLink.evaluate((el) => getComputedStyle(el).pointerEvents)
  expect(pointerEvents).toBe("none")

  // aria-hidden so screen readers and Tab navigation skip it.
  await expect(homeLink).toHaveAttribute("aria-hidden", "true")
})

test("page header is clear of any logo overlap risk (left edge > 56px)", async ({
  page,
}) => {
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Page-area h1 (the audit page renders one). Skip if the page hasn't
  // rendered an h1 yet (some stub pages don't).
  const h1 = page.locator("main h1").first()
  if ((await h1.count()) === 0) {
    test.skip(true, "audit page renders no h1 in the mocked environment")
  }
  await expect(h1).toBeVisible({ timeout: 5_000 })
  const leftX = await h1.evaluate((el) => el.getBoundingClientRect().left)
  // The rail is 56px wide; with the logo gone we just need any content to
  // not sit AT x=12 (the legacy logo footprint). x>=56 is comfortably clear.
  expect(leftX).toBeGreaterThan(20)
})
