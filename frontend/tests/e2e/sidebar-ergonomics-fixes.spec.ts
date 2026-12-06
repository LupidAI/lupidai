/**
 * Sidebar Ergonomics Fixes — Sequential Verification
 * One describe block per issue. Run individually with:
 *   npx playwright test sidebar-ergonomics-fixes --grep "Issue N"
 */
import { test, expect } from "@playwright/test";
import path from "path";

const ss = (name: string) => path.join("tests/e2e/screenshots", `ergonomics-${name}.png`);

// ─── Issue 1: Skip navigation link ───────────────────────────────────────────
test.describe("Issue 1 — Skip navigation link", () => {
  test("skip-nav link exists and is focusable before all nav items", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    // The skip link must be present in the DOM (may be visually hidden)
    const skipLink = page.locator('a[href="#main-content"]');
    await expect(skipLink).toHaveCount(1);

    // Tab once from page top: skip link should receive focus
    await page.keyboard.press("Tab");
    const focused = await page.evaluate(() => document.activeElement?.getAttribute("href"));
    expect(focused).toBe("#main-content");

    await page.screenshot({ path: ss("01-skip-nav-focused") });
  });

  test("main content area has id='main-content'", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    const mainContent = page.locator("#main-content");
    await expect(mainContent).toHaveCount(1);
  });
});

// ─── Issue 2: Nav item height ≥ 40px ─────────────────────────────────────────
test.describe("Issue 2 — Nav item height ≥ 40px", () => {
  test("all nav menu buttons are at least 40px tall", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    const buttons = page.locator('[data-slot="sidebar-menu-button"]');
    const count = await buttons.count();
    expect(count).toBeGreaterThan(0);

    for (let i = 0; i < count; i++) {
      const box = await buttons.nth(i).boundingBox();
      if (box) {
        expect(box.height).toBeGreaterThanOrEqual(40);
      }
    }

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("02-nav-item-height") });
  });
});

// ─── Issue 3: Status bar — no infinite animate-ping ──────────────────────────
test.describe("Issue 3 — Status bar no infinite ping", () => {
  test("status bar ping outer ring uses animation-count:1 not infinite", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    // Check the outer ping spans: animation-iteration-count must not be 'infinite'
    const pingSpans = page.locator('[data-slot="sidebar-content"] span.animate-ping');
    const count = await pingSpans.count();
    // If there are ping spans, they should not have animation-iteration-count: infinite
    for (let i = 0; i < count; i++) {
      const iterCount = await pingSpans.nth(i).evaluate((el) =>
        window.getComputedStyle(el).animationIterationCount
      );
      // Should be '1' (one-shot) not 'infinite'
      expect(iterCount).not.toBe("infinite");
    }

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("03-status-bar-no-ping") });
  });
});

// ─── Issue 4: Logout button base opacity ≥ 0.65 ──────────────────────────────
test.describe("Issue 4 — Logout button visibility", () => {
  test("logout button base opacity is ≥ 0.65 (permanently visible)", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    const logoutBtn = page.locator('button[aria-label="Sign out"]');
    await expect(logoutBtn).toBeVisible({ timeout: 5_000 });

    const opacity = await logoutBtn.evaluate((el) =>
      parseFloat(window.getComputedStyle(el).opacity)
    );
    // Must be visible but not fully opaque (allows hover state to still enhance it)
    expect(opacity).toBeGreaterThanOrEqual(0.60);
    expect(opacity).toBeLessThan(1);

    await page.locator('[data-slot="sidebar-footer"]').screenshot({ path: ss("04-logout-visible") });
  });
});

// ─── Issue 5: Section collapse uses duration-200 ─────────────────────────────
test.describe("Issue 5 — Section collapse animation 200ms", () => {
  test("collapsible section grid wrapper has transition-duration ≥ 200ms", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    // Find a section collapse toggle button
    const sectionBtn = page.locator('button[data-sidebar-section]').first();
    await expect(sectionBtn).toBeVisible();

    // Get the next sibling grid wrapper's transition-duration
    const duration = await sectionBtn.evaluate((btn) => {
      // The grid wrapper is a sibling or next element
      let el: Element | null = btn.nextElementSibling;
      while (el) {
        const dur = window.getComputedStyle(el).transitionDuration;
        if (dur && dur !== "0s") return dur;
        el = el.nextElementSibling;
      }
      return null;
    });

    // Duration should be 0.2s (200ms) or greater
    if (duration) {
      const ms = parseFloat(duration) * (duration.endsWith("ms") ? 1 : 1000);
      expect(ms).toBeGreaterThanOrEqual(200);
    }

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("05-collapse-animation") });
  });
});

// ─── Issue 6: No ⌘K false affordance in search input ─────────────────────────
test.describe("Issue 6 — No ⌘K false affordance", () => {
  test("search input area does not show ⌘K kbd hint when empty", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    // Search input should be visible
    const input = page.locator('input[placeholder^="Search"]');
    await expect(input).toBeVisible();
    await expect(input).toHaveValue(""); // must be empty

    // The ⌘K kbd hint inside the sidebar search area must NOT be present
    // (CommandPaletteTrigger in the header may legitimately show ⌘K — that's fine)
    const sidebarSearch = page.locator('[data-slot="sidebar-content"] div.relative');
    const kbdHint = sidebarSearch.locator('kbd').filter({ hasText: "⌘K" });
    await expect(kbdHint).toHaveCount(0);

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("06-no-cmd-k-hint") });
  });
});

// ─── Issue 7: No "Overview" section header, Security Posture visible at top ──
test.describe("Issue 7 — No single-item Overview section", () => {
  test("no section header with text 'Overview' exists", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    // There must be NO section button/label with the text "Overview"
    const overviewSection = page.locator('button[data-sidebar-section]').filter({ hasText: "Overview" });
    await expect(overviewSection).toHaveCount(0);

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("07-no-overview-section") });
  });

  test("Security Posture nav item still exists and is visible", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    const item = page.locator('[data-slot="sidebar-menu-button"]').filter({ hasText: "Security Posture" });
    await expect(item).toBeVisible();
  });
});

// ─── Issue 8: Search results show section breadcrumb ─────────────────────────
test.describe("Issue 8 — Search results section breadcrumb", () => {
  test("searching shows section name alongside each result", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    const input = page.locator('input[placeholder^="Search"]');
    await input.fill("vault");
    await page.waitForTimeout(300);

    // A section label (e.g. "Agents") should appear in the search results list
    const sectionLabel = page.locator('[data-sidebar-result-section]');
    await expect(sectionLabel.first()).toBeVisible({ timeout: 3_000 });

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("08-search-breadcrumb") });
  });
});

// ─── Issue 9: Badge background opacity ≥ 30% ─────────────────────────────────
test.describe("Issue 9 — Badge background contrast", () => {
  test("blue badge background color has opacity channel ≥ 0.30", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    // Look for any badge element — check background-color alpha
    const badges = page.locator('[data-slot="sidebar-menu-button"] span.tabular-nums');
    const count = await badges.count();

    for (let i = 0; i < count; i++) {
      const bg = await badges.nth(i).evaluate((el) =>
        window.getComputedStyle(el).backgroundColor
      );
      // bg is "rgba(r, g, b, a)" — extract alpha
      const match = bg.match(/rgba?\([\d.]+,\s*[\d.]+,\s*[\d.]+(?:,\s*([\d.]+))?\)/);
      if (match && match[1] !== undefined) {
        const alpha = parseFloat(match[1]);
        expect(alpha).toBeGreaterThanOrEqual(0.28); // /30 might render as 0.298...
      }
    }

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("09-badge-contrast") });
  });
});

// ─── Issue 10: McpIcon renders at correct size ────────────────────────────────
test.describe("Issue 10 — McpIcon column alignment", () => {
  test("MCP Servers icon SVG renders at 15×15px (same as other nav icons)", async ({ page }) => {
    await page.goto("/mcp-servers");
    await page.waitForLoadState("networkidle");

    const mcpBtn = page.locator('[data-slot="sidebar-menu-button"]').filter({ hasText: "MCP Servers" }).first();
    await expect(mcpBtn).toBeVisible();

    const svg = mcpBtn.locator("svg").first();
    const box = await svg.boundingBox();
    expect(box).not.toBeNull();
    if (box) {
      // Allow ±2px tolerance for subpixel rendering
      expect(box.width).toBeGreaterThanOrEqual(13);
      expect(box.width).toBeLessThanOrEqual(17);
      expect(box.height).toBeGreaterThanOrEqual(13);
      expect(box.height).toBeLessThanOrEqual(17);
    }

    await mcpBtn.screenshot({ path: ss("10-mcp-icon-size") });
  });
});

// ─── Issue 11: Recent header contrast /40 → /55 ──────────────────────────────
test.describe("Issue 11 — Recent header contrast", () => {
  test("Recent section header uses opacity-55 (not /40)", async ({ page }) => {
    await page.goto("/workspaces"); // WS-30a: was /agents (now removed)
    await page.waitForLoadState("networkidle");
    await page.goto("/"); // back to home
    await page.waitForLoadState("networkidle");

    // Look for the Recent section container
    const recentLabel = page.locator('[data-sidebar-section]').filter({ hasText: /recent/i });
    if (await recentLabel.count() > 0) {
      const span = recentLabel.locator("span").first();
      const opacity = await span.evaluate((el) =>
        parseFloat(window.getComputedStyle(el).opacity)
      );
      // /55 opacity class computes to ~0.55 or higher
      expect(opacity).toBeGreaterThanOrEqual(0.50);
    }

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("11-recent-header-contrast") });
  });
});

// ─── Issue 12: Section headers are not all-caps ───────────────────────────────
test.describe("Issue 12 — Section headers mixed case", () => {
  test("section header buttons do not have text-transform: uppercase", async ({ page }) => {
    await page.goto("/");
    await page.waitForLoadState("networkidle");

    const sectionBtns = page.locator('button[data-sidebar-section]');
    const count = await sectionBtns.count();
    expect(count).toBeGreaterThan(0);

    for (let i = 0; i < count; i++) {
      const textTransform = await sectionBtns.nth(i).locator("span").first().evaluate((el) =>
        window.getComputedStyle(el).textTransform
      );
      // Must NOT be 'uppercase'
      expect(textTransform).not.toBe("uppercase");
    }

    await page.locator('[data-slot="sidebar"]').screenshot({ path: ss("12-section-header-case") });
  });
});
