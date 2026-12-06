import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
})

test("sessions page shows the U01b banner pointing operators at /users", async ({ page }) => {
  await page.goto("/sessions")
  await page.waitForLoadState("networkidle")

  const banner = page.getByTestId("session-explorer-banner")
  await expect(banner).toBeVisible()

  const link = banner.getByRole("link", { name: /users/i })
  await expect(link).toHaveAttribute("href", "/users")
})
