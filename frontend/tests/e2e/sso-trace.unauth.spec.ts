import { test, expect } from "@playwright/test"

const ADMIN_PASSWORD = process.env.ZITADEL_ADMIN_PASSWORD ?? "admin123#"

test("SSO login - full flow should redirect to dashboard", async ({ page }) => {
  await page.goto("/login")
  await page.getByRole("button", { name: /sign in with zitadel sso/i }).click()
  await page.waitForURL(/localhost:8080/, { timeout: 10000 })

  await page.locator("input[name=loginName]").fill("admin@agentum.local")
  await page.locator("#submit-button").click({ force: true })
  await page.waitForTimeout(2000)

  const pwField = page.locator("input[name=password]")
  await pwField.waitFor({ state: "visible", timeout: 5000 })
  await pwField.fill(ADMIN_PASSWORD)
  await page.locator("#submit-button").click({ force: true })

  // Should redirect back to localhost:3000 after successful login
  await page.waitForURL(/localhost:3000/, { timeout: 10000 })
  console.log("SUCCESS! Final URL:", page.url())
})
