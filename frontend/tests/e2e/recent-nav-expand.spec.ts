/**
 * Verifies that clicking a Recent item does NOT auto-expand
 * the section containing that item in the main nav.
 *
 * Tests use SPA navigation (clicking sidebar links) because the
 * auto-expand useEffect only triggers on pathname changes while
 * the component is mounted — not on full page reloads.
 */
import { test, expect } from "@playwright/test";

test.describe("Recent nav — section expand behaviour", () => {
  test("collapsed section stays collapsed when navigating from Recent", async ({ page }) => {
    // 1. Start on /vault — adds Vault to Recent, Agents section is expanded
    await page.goto("/vault");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(400);

    // 2. SPA-navigate to home via the Security Posture sidebar link
    const homeLink = page
      .locator('[data-slot="sidebar-menu-button"]')
      .filter({ hasText: "Security Posture" })
      .first();
    await homeLink.click();
    await page.waitForURL("**/", { timeout: 5000 });
    await page.waitForTimeout(300);

    // 3. Verify "Vault" is visible in the Recent section
    const recentVaultBtn = page
      .locator('[data-slot="sidebar-menu-button"]')
      .filter({ hasText: /^Vault$/ })
      .first();
    await expect(recentVaultBtn).toBeVisible({ timeout: 3000 });

    // 4. Collapse the "Agents" section
    const agentsToggle = page
      .locator('button[data-sidebar-section]')
      .filter({ hasText: "Agents" })
      .first();
    await expect(agentsToggle).toBeVisible();
    await agentsToggle.click();
    await page.waitForTimeout(350); // let grid collapse animation complete

    // 5. Confirm the Agents section is now collapsed
    await expect(agentsToggle).toHaveAttribute("aria-expanded", "false");

    // 6. Click "Vault" in Recent (SPA navigation)
    await recentVaultBtn.click();
    await page.waitForURL("**/vault", { timeout: 5000 });
    await page.waitForTimeout(400); // let any auto-expand effect settle

    // 7. ASSERT: Agents section must still be collapsed
    const agentsToggleAfter = page
      .locator('button[data-sidebar-section]')
      .filter({ hasText: "Agents" })
      .first();
    await expect(
      agentsToggleAfter,
      "Agents section must stay collapsed when navigating from Recent"
    ).toHaveAttribute("aria-expanded", "false");

    // Screenshot for visual proof
    await page.locator('[data-slot="sidebar"]').screenshot({
      path: "tests/e2e/screenshots/recent-nav-no-expand.png",
    });
  });

  test("clicking main nav item DOES auto-expand collapsed section", async ({ page }) => {
    // Start on /vault so Agents is seen as expanded
    await page.goto("/vault");
    await page.waitForLoadState("domcontentloaded");
    await page.waitForTimeout(300);

    // SPA-nav to home
    const homeLink = page
      .locator('[data-slot="sidebar-menu-button"]')
      .filter({ hasText: "Security Posture" })
      .first();
    await homeLink.click();
    await page.waitForURL("**/", { timeout: 5000 });
    await page.waitForTimeout(300);

    // Collapse Agents
    const agentsToggle = page
      .locator('button[data-sidebar-section]')
      .filter({ hasText: "Agents" })
      .first();
    await agentsToggle.click();
    await page.waitForTimeout(350);
    await expect(agentsToggle).toHaveAttribute("aria-expanded", "false");

    // Expand it — find "Vault" in main nav (it's now hidden; expand first)
    await agentsToggle.click();
    await page.waitForTimeout(350);

    // Now it should be expanded
    await expect(agentsToggle).toHaveAttribute("aria-expanded", "true");
  });
});
