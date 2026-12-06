import { test, expect } from "@playwright/test"
import { mockApi, mockProjectShell, projectUrl } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockProjectShell(page)
})

test("sessions page — loads with table", async ({ page }) => {
  await page.goto(projectUrl("/sessions"))
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Sessions")
  await expect(page.locator("table")).toBeVisible()
})

test("sessions page — renders session rows with actions", async ({ page }) => {
  await page.route("**/api/v1/sessions**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        sessions: [
          {
            session_id: "sess_abc123456789",
            agent_id: "agt_test123",
            source_ip: "10.0.0.1",
            started_at: new Date().toISOString(),
            ended_at: null,
            status: "active",
          },
        ],
        total: 1,
      }),
    })
  })

  await page.goto(projectUrl("/sessions"))
  await page.waitForLoadState("networkidle")

  // Session row with truncated ID
  await expect(page.getByText(/sess_abc1/).first()).toBeVisible()
  await expect(page.getByText("10.0.0.1")).toBeVisible()
})
