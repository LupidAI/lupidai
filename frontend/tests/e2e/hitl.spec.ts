import { test, expect } from "@playwright/test"
import { mockApi, mockProjectShell, projectUrl } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockProjectShell(page)
})

test("hitl page — empty queue shows message", async ({ page }) => {
  await page.goto(projectUrl("/hitl"))
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Pending Approvals")
})

test("hitl page — pending requests render with approve/deny", async ({ page }) => {
  await page.route("**/api/v1/hitl**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        requests: [
          {
            request_id: "req_001",
            agent_id: "agt_test123",
            action: "tool:stripe.charges.create",
            resource: "stripe-api",
            context: { amount: 9999 },
            created_at: new Date().toISOString(),
            status: "pending",
            decided_at: null,
            decided_by: null,
            reason: null,
          },
        ],
        total: 1,
      }),
    })
  })

  await page.goto(projectUrl("/hitl"))
  await page.waitForLoadState("networkidle")

  // Request should be visible
  await expect(page.getByText("stripe.charges.create")).toBeVisible()

  // Approve and Deny buttons should be present for admin
  await expect(page.getByRole("button", { name: /approve/i }).first()).toBeVisible()
  await expect(page.getByRole("button", { name: /deny/i }).first()).toBeVisible()
})
