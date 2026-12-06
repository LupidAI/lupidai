import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)

  // Empty matrix.
  await page.route("**/api/v1/agents/*/users/activity-matrix**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        from: "2026-04-12",
        to: "2026-05-12",
        limit: 100,
        offset: 0,
        users: [],
        cells: [],
      }),
    })
  })

  await page.route("**/api/v1/agents/*/analytics**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        from: "2026-04-12",
        to: "2026-05-12",
        bucket_size: "day",
        buckets: [],
      }),
    })
  })

  await page.route("**/api/v1/agents/*/users?**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        users: [],
        limit: 50,
        offset: 0,
      }),
    })
  })
})

test("users page shows empty state when an agent has no users", async ({ page }) => {
  await page.goto("/users")
  await page.waitForLoadState("networkidle")
  const pickerTrigger = page.getByRole("button", { name: /select an agent/i })
  await pickerTrigger.click()
  await page.getByRole("option").first().click()

  await expect(page.getByTestId("cohort-heatmap-empty")).toBeVisible()
})

test("users page shows pick-an-agent state on first load", async ({ page }) => {
  await page.goto("/users")
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Users")
  // Without a selected agent we show the pick-an-agent empty state.
  await expect(page.getByText(/Pick an agent/i).first()).toBeVisible()
})
