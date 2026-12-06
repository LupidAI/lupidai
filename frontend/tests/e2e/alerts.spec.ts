import { test, expect } from "@playwright/test"
import { mockApi, mockProjectShell, projectUrl } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockProjectShell(page)
})

test("alerts page — loads and shows heading", async ({ page }) => {
  await page.goto(projectUrl("/alerts"))
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Alerts")
})

test("alerts page — renders alert rows with ack button", async ({ page }) => {
  await page.route("**/api/v1/alerts**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        alerts: [
          {
            alert_id: "alrt_001",
            agent_id: "agt_test123",
            alert_type: "anomaly_detected",
            severity: "high",
            title: "Unusual access pattern detected",
            detail: {},
            ts: new Date().toISOString(),
            acked: false,
            acked_at: null,
            acked_by: null,
          },
        ],
        total: 1,
      }),
    })
  })

  await page.goto(projectUrl("/alerts"))
  await page.waitForLoadState("networkidle")

  await expect(page.getByText(/Unusual access pattern/).first()).toBeVisible({ timeout: 10000 })
  await expect(page.getByRole("button", { name: /ack/i }).first()).toBeVisible()
})
