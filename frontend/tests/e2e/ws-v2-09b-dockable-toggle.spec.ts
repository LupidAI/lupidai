/**
 * WS-V2-09b / WS-V2-09d-phase-a — DockableTopBar `Cmd+\` toggle + per-scope
 * localStorage + SharedLogo opacity-tracks-LupiShell-mode.
 *
 * Verifies:
 *   - `Cmd+\` toggles the DockableTopBar between docked and floating mode.
 *   - Per-scope state (`lupid.topbar.workspace` and `lupid.topbar.project`)
 *     is persisted in localStorage independently.
 *   - The dock/undock chevron click is equivalent to the keyboard shortcut.
 *   - WS-V2-09d-phase-a Fix 1 (FQ-final.1): the LupiShell SharedLogo
 *     (`[aria-label="Home"]`) tracks LupiShell's docked↔floating state —
 *     opacity 1 + transform translateX(0) when docked, opacity 0 +
 *     transform translateX(-56px) when floating. (LupiShell mode is
 *     independent of DockableTopBar mode; we toggle it via Cmd+B.)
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

test("workspace DockableTopBar — Cmd+\\ toggles docked → floating and persists in localStorage", async ({
  page,
}) => {
  await mockProjectShell(page) // also stubs the parent workspace
  await page.goto(projectUrl("/"))

  // Project-scope DockableTopBar starts docked.
  const bar = page.getByTestId("project-tab-overview")
  await expect(bar).toBeVisible({ timeout: 15_000 })
  await expect(bar).toHaveAttribute("data-mode", "docked")

  // Cmd+\ → floating.
  await page.keyboard.press("Meta+\\")
  await expect(bar).toHaveAttribute("data-mode", "floating", { timeout: 5_000 })

  // localStorage carries the new mode.
  const stored = await page.evaluate(() =>
    window.localStorage.getItem("lupid.topbar.project"),
  )
  expect(stored).toBe("floating")

  // Cmd+\ again → docked.
  await page.keyboard.press("Meta+\\")
  await expect(bar).toHaveAttribute("data-mode", "docked", { timeout: 5_000 })
})

test("dock chevron click toggles the mode (equivalent to Cmd+\\)", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))

  const bar = page.getByTestId("project-tab-overview")
  await expect(bar).toBeVisible({ timeout: 15_000 })
  await expect(bar).toHaveAttribute("data-mode", "docked")

  await page.getByTestId("dockable-top-bar-toggle").click()
  await expect(bar).toHaveAttribute("data-mode", "floating", { timeout: 5_000 })
})

test("Cmd+\\ at /tenant is a no-op — DockableTopBar is never mounted there", async ({
  page,
}) => {
  await page.goto("/tenant")
  await expect(page.getByTestId("lupi-shell")).toBeVisible({ timeout: 15_000 })

  // No DockableTopBar at tenant scope.
  await expect(page.getByTestId("workspace-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-overview")).toHaveCount(0)

  // Pressing the shortcut must NOT mount anything — and nothing crashes.
  await page.keyboard.press("Meta+\\")
  await expect(page.getByTestId("workspace-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-overview")).toHaveCount(0)
})

test("SharedLogo — opacity 1 when LupiShell docked, 0 when floating (FQ-final.1)", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))

  const lupiShell = page.getByTestId("lupi-shell")
  await expect(lupiShell).toBeVisible({ timeout: 15_000 })

  // LupiShell's starting mode is the persisted one. Force it to docked
  // first by toggling until we observe `data-mode="docked"` on the marker.
  const ensureDocked = async () => {
    const mode = await lupiShell.getAttribute("data-mode")
    if (mode !== "docked") {
      await page.keyboard.press("Meta+b")
      await expect(lupiShell).toHaveAttribute("data-mode", "docked", {
        timeout: 5_000,
      })
    }
  }
  await ensureDocked()

  const homeLink = page.locator('[aria-label="Home"]').first()
  await expect(homeLink).toHaveCount(1)
  // Docked: opacity ~1, translateX(0).
  await expect
    .poll(async () => Number(await homeLink.evaluate((el) => getComputedStyle(el).opacity)))
    .toBeGreaterThan(0.9)

  // Toggle to floating via Cmd+B (LupiShell shortcut).
  await page.keyboard.press("Meta+b")
  await expect(lupiShell).toHaveAttribute("data-mode", "floating", {
    timeout: 5_000,
  })

  // Floating: opacity drops to ~0, transform pulls it off-screen.
  await expect
    .poll(async () => Number(await homeLink.evaluate((el) => getComputedStyle(el).opacity)), {
      timeout: 2_000,
    })
    .toBeLessThan(0.1)

  // Transform should pull left by the rail width (~56px). The exact matrix
  // depends on the browser, but the X component should be negative.
  const xTranslate = await homeLink.evaluate((el) => {
    const t = getComputedStyle(el).transform
    if (t === "none" || !t) return 0
    // matrix(a, b, c, d, tx, ty) — the 5th value (index 4) is tx
    const m = t.match(/matrix\(([^)]+)\)/)
    if (!m) return 0
    const parts = m[1].split(",").map((v) => parseFloat(v.trim()))
    return parts.length >= 6 ? parts[4] : 0
  })
  expect(xTranslate).toBeLessThan(-10) // negative direction, off-screen
})
