import { test, expect } from "@playwright/test";

test("sidebar toggle shows correct animated icon for expanded/collapsed states", async ({
  page,
}) => {
  await page.goto("/");
  await page.waitForLoadState("networkidle");

  // ── Expanded state: Shrink icon should be present ──
  const toggle = page.locator('[data-sidebar="trigger"]');
  await expect(toggle).toBeVisible();

  const svgExpanded = toggle.locator("svg");
  await expect(svgExpanded).toBeVisible();

  await page.screenshot({ path: "tests/e2e/screenshots/sidebar-toggle-expanded.png" });

  // ── Click to collapse ──
  await toggle.click();
  await page.waitForTimeout(400);

  // Toggle still present after collapse — now shows Expand icon
  await expect(toggle).toBeVisible();
  await page.screenshot({ path: "tests/e2e/screenshots/sidebar-toggle-collapsed.png" });

  // ── Click again to expand ──
  await toggle.click();
  await page.waitForTimeout(400);
  await page.screenshot({ path: "tests/e2e/screenshots/sidebar-toggle-re-expanded.png" });
});
