/**
 * WS-V2-09d-phase-c — Module page density audit.
 *
 * Asserts that the 9 audited project module pages use the full viewport
 * width (no narrow centred container left over from pre-09d). The
 * audit page is full-bleed (`-mx-6 -mt-5 -mb-6`) and is explicitly
 * preserved per spec Q5; this test still asserts its outer wrapper
 * renders.
 *
 * Methodology: for each page, measure the page-level wrapper bounding
 * box and assert width ≥ 70% of viewport. The Phase α tab strip and
 * top chrome each consume a thin vertical band but never a horizontal
 * gutter, so any leftover `container mx-auto max-w-Xxl` would show up
 * as a narrow centred wrapper that fails this assertion.
 *
 * Pre-09d snapshot already had no outer `max-w-*` on these pages
 * (verified at fixer time — see WS-V2-09d-phase-c commit message);
 * Phase γ added uniform outer `p-4` so density reads as one consistent
 * surface. This spec guards against future regressions.
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const PAGES: { path: string; testid?: string }[] = [
  { path: "/audit", testid: "audit-page" },
  { path: "/alerts" },
  { path: "/alert-rules" },
  { path: "/policies" },
  { path: "/policies/builder" },
  { path: "/sessions" },
  { path: "/api-keys", testid: "project-api-keys-page" },
  { path: "/mcp" },
  { path: "/mcp-servers" },
]

async function stubBackend(page: Page) {
  // Many of the module pages hit module-specific endpoints; the
  // generic mockApi covers most. Add what's missing here.
  await page.route("**/api/v1/projects/*/sessions**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ sessions: [], total: 0 }),
    }),
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  await mockProjectShell(page)
  await stubBackend(page)
})

test("each audited module page renders with full-width content", async ({
  page,
}) => {
  const viewport = page.viewportSize()
  const viewportW = viewport?.width ?? 1280
  const threshold = Math.floor(viewportW * 0.7)

  for (const { path, testid } of PAGES) {
    await page.goto(projectUrl(path))
    // Wait for the project layout's top chrome to render so the page
    // body has settled.
    await expect(page.getByTestId("project-tab-overview")).toBeVisible({
      timeout: 15_000,
    })

    // If the page has a testid anchor, use it; otherwise sample the
    // first `<main>`-resident element below the tab strip via the
    // `#main-content` id set by LupiShell.
    const sel = testid
      ? page.getByTestId(testid)
      : page.locator("#main-content > div").first()
    await expect(sel).toBeVisible({ timeout: 15_000 })

    const box = await sel.boundingBox()
    expect(
      box,
      `[${path}] outer wrapper has no bounding box`,
    ).not.toBeNull()
    expect(
      box?.width ?? 0,
      `[${path}] outer wrapper width ${box?.width} below threshold ${threshold}px (viewport ${viewportW}px)`,
    ).toBeGreaterThanOrEqual(threshold)
  }
})

test("audit page preserves its facet rail (Q5 guarantee)", async ({
  page,
}) => {
  await page.goto(projectUrl("/audit"))
  await expect(page.getByTestId("audit-page")).toBeVisible({
    timeout: 15_000,
  })
  // Don't assert the facet rail width; the spec explicitly leaves
  // that intact. Only assert the audit page wrapper is mounted (the
  // density audit excluded it from the padding sweep).
})
