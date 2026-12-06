/**
 * LIVE end-to-end flow against the real Docker stack + real backend.
 *
 * Unlike the other e2e specs, this does NOT mock the API (no page.route).
 * It drives the actual UI through the BFF → Rust backend → Postgres so we
 * validate the real integration: workspace create/detail, members, tenant
 * section. Run via the `admin` project (depends on login.setup.ts) with
 * ZITADEL_ADMIN_PASSWORD set to the live admin password.
 *
 * Each step captures a screenshot under test-results/live-flow/ for visual
 * confirmation, and asserts the page did NOT 404 / error.
 */
import { test, expect, type Page } from "@playwright/test"

const SHOTS = "test-results/live-flow"

async function assertNot404(page: Page, label: string) {
  const body = await page.locator("body").innerText()
  expect(body, `${label} should not 404`).not.toContain("This page could not be found")
  expect(body, `${label} should not show internal error`).not.toMatch(/internal server error/i)
}

test.describe("live flow (real backend)", () => {
  test("workspace selector renders", async ({ page }) => {
    await page.goto("/workspaces")
    await expect(page).toHaveURL(/\/workspaces/)
    await assertNot404(page, "workspaces selector")
    await page.screenshot({ path: `${SHOTS}/01-selector.png`, fullPage: true })
  })

  test("create workspace → detail loads (no 404)", async ({ page }) => {
    const unique = `flow-${Date.now().toString(36)}`
    await page.goto("/workspaces/new")
    await assertNot404(page, "new workspace form")

    await page.getByLabel(/name/i).first().fill(`Flow ${unique}`)
    // Slug field is optional; fill to make the URL deterministic-ish.
    const slug = page.getByLabel(/slug/i)
    if (await slug.count()) await slug.first().fill(unique)

    await page.getByRole("button", { name: /create workspace/i }).click()

    // Should navigate to /workspaces/{uuid} and NOT 404.
    await page.waitForURL(/\/workspaces\/[0-9a-f-]{36}/, { timeout: 15_000 })
    await assertNot404(page, "workspace detail after create")
    await page.screenshot({ path: `${SHOTS}/02-detail.png`, fullPage: true })

    // Members sub-page (the endpoint that 500'd before the PgPool fix).
    const url = new URL(page.url())
    await page.goto(`${url.pathname}/members`)
    await assertNot404(page, "workspace members")
    await page.screenshot({ path: `${SHOTS}/03-members.png`, fullPage: true })
  })

  test("tenant section renders", async ({ page }) => {
    await page.goto("/tenant")
    await assertNot404(page, "tenant home")
    await page.screenshot({ path: `${SHOTS}/04-tenant.png`, fullPage: true })

    await page.goto("/tenant/groups")
    await assertNot404(page, "tenant groups")
    await page.screenshot({ path: `${SHOTS}/05-groups.png`, fullPage: true })
  })
})
