import { test } from "@playwright/test";

test("capture section headers for UI review", async ({ page }) => {
  await page.goto("/");
  await page.waitForLoadState("domcontentloaded");
  await page.waitForTimeout(700);
  await page.locator('[data-slot="sidebar"]').screenshot({
    path: "tests/e2e/screenshots/section-headers-audit.png",
  });
});
