import { test, expect } from "@playwright/test"
import { mockApi, mockProjectShell, projectUrl } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockProjectShell(page)
})

test("audit page — loads three-panel layout", async ({ page }) => {
  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  // New design: full-bleed three-panel grid, no h1, no table
  await expect(page.locator("[data-testid='audit-page']")).toBeVisible({ timeout: 8000 })
  await expect(page.locator("[data-testid='command-bar']")).toBeVisible()
  await expect(page.locator("[data-testid='facet-rail']")).toBeVisible()
  await expect(page.locator("[data-testid='event-stream']")).toBeVisible()
})

test("audit page — command bar search input is present", async ({ page }) => {
  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")
  await expect(page.locator("[data-testid='search-input']")).toBeVisible()
})

test("audit page — audit events render as div rows", async ({ page }) => {
  await page.route("**/api/v1/audit**", (route) => {
    const url = route.request().url()
    const method = route.request().method()
    if (method === "POST") {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ pruned: 0, older_than_days: 90 }) })
    } else if (url.includes("/timeline")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ buckets: [], total_events: 0 }) })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          events: [
            {
              event_id: "evt_001",
              event_type: "policy_allow",
              ts: new Date().toISOString(),
              agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
              session_id: "sess_001",
              actor: "agt_test123",
              tool: "stripe.charges.list",
              resource: "stripe-api",
              outcome: "allow",
              rule_id: "rule_001",
              risk_score: 0.1,
              detail: {},
            },
          ],
          total: 1,
        }),
      })
    }
  })

  await page.goto(projectUrl("/audit"))
  await page.waitForLoadState("networkidle")

  // New: event rows are divs with data-testid="event-row", not <tr>
  await expect(page.locator("[data-testid='event-row']").first()).toBeVisible({ timeout: 10000 })
  // event_type rendered with spaces replacing underscores
  await expect(page.getByText("policy allow").first()).toBeVisible()
  await expect(page.locator("[data-testid='facet-outcome']").first()).toBeVisible()
})
