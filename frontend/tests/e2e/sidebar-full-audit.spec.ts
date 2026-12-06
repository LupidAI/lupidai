/**
 * SIDEBAR FULL AUDIT — captures every meaningful state for design critique
 */
import { test } from "@playwright/test";

test.describe("Sidebar Full Audit", () => {
  test("full sidebar — default expanded state", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(800);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-1-default.png",
    });
  });

  test("sidebar — active item highlight (vault page)", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/vault");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(800);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-2-active-vault.png",
    });
  });

  test("sidebar — active item highlight (workspaces page)", async ({ page }) => {
    // WS-30a: /agents replaced with /workspaces (the new authenticated home).
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/workspaces");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(800);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-3-active-agents.png",
    });
  });

  test("sidebar — collapsed section state", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(600);
    // Collapse Agents section
    const agentsToggle = page
      .locator('button[data-sidebar-section]')
      .filter({ hasText: "Agents" })
      .first();
    await agentsToggle.click();
    await page.waitForTimeout(400);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-4-collapsed-agents.png",
    });
  });

  test("sidebar — all sections collapsed", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(600);
    const toggles = page.locator('button[data-sidebar-section]');
    const count = await toggles.count();
    for (let i = 0; i < count; i++) {
      await toggles.nth(i).click();
      await page.waitForTimeout(250);
    }
    await page.waitForTimeout(400);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-5-all-collapsed.png",
    });
  });

  test("sidebar — icon-only collapsed rail", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(600);
    // Click sidebar toggle to collapse to icon rail
    const toggleBtn = page.locator('[data-sidebar="rail"]').first();
    const toggleBtn2 = page.locator('button[aria-label*="sidebar"], button[aria-label*="Sidebar"], button[aria-label*="toggle"], button[aria-label*="Toggle"]').first();
    try {
      await toggleBtn.click({ timeout: 2000 });
    } catch {
      try {
        await toggleBtn2.click({ timeout: 2000 });
      } catch {
        // fallback: look for any sidebar rail/trigger
      }
    }
    await page.waitForTimeout(600);
    await page.screenshot({
      path: "tests/e2e/screenshots/audit-6-icon-rail.png",
      fullPage: false,
    });
  });

  test("sidebar — hover state capture (move to menu items)", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(600);
    // Hover over a non-active nav item
    const auditLink = page
      .locator('[data-slot="sidebar-menu-button"]')
      .filter({ hasText: "Audit" })
      .first();
    await auditLink.hover();
    await page.waitForTimeout(300);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-7-hover-state.png",
    });
  });

  test("sidebar — full page layout context", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(800);
    await page.screenshot({
      path: "tests/e2e/screenshots/audit-8-full-page.png",
      fullPage: false,
    });
  });

  test("sidebar — mcp page active state", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/mcp");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(800);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-9-active-mcp.png",
    });
  });

  test("sidebar — recent items populated", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    // Visit a few pages to populate recent
    await page.goto("/vault");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(300);
    // WS-30a: /agents replaced with /workspaces (the new authenticated home).
    await page.goto("/workspaces");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(300);
    await page.goto("/audit");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(300);
    await page.goto("/");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(800);
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/audit-10-recent-populated.png",
    });
  });
});
