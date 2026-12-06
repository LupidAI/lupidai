/**
 * WS-V2-09c-phase-a Fix 5 — Global `/integrations` URL is gone
 * (Q-09c.3 locked: integrations are project-only).
 *
 * The `app/(dashboard)/integrations/` subtree (page.tsx + layout.tsx +
 * [addonId]/page.tsx) was deleted. Direct visits to `/integrations`
 * should land on the Next.js 404 page rather than rendering the old
 * tenant-scope marketplace.
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("`/integrations` returns 404", async ({ page }) => {
  // Use `waitUntil: "commit"` so we get the response status even on the
  // Next.js 404 page (which doesn't fire `load` reliably in test mode).
  const resp = await page.goto("/integrations", { waitUntil: "commit" })
  expect(resp?.status()).toBe(404)
})

test("`/integrations` with a query string still 404s", async ({ page }) => {
  const resp = await page.goto("/integrations?scope=tenant", {
    waitUntil: "commit",
  })
  expect(resp?.status()).toBe(404)
})
