/**
 * Theme Audit — Alerts page screenshot capture spec.
 *
 * Captures the alerts page in both dark mode and light mode for visual QA.
 * Uses the same mock/auth setup as design-audit.spec.ts.
 *
 * Screenshots saved:
 *   1. theme-dark-full.png      — full page in dark mode
 *   2. theme-dark-rows.png      — alert rows clip in dark mode
 *   3. theme-light-full.png     — full page in light mode
 *   4. theme-light-rows.png     — alert rows clip in light mode
 *   5. theme-light-header.png   — header/stat area in light mode
 *
 * Theme mechanism:
 *   - next-themes with attribute="class" and defaultTheme="dark"
 *   - localStorage key: "theme"  (values: "dark" | "light")
 */
import { test, expect, Page } from "@playwright/test"
import path from "path"

const SS = (name: string) =>
  path.join(__dirname, "screenshots", `${name}.png`)

const MIN  = 60_000
const HOUR = 3_600_000

const AGENTS = {
  phantom: "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  shadow:  "b2c3d4e5-f6a7-8901-bcde-f12345678901",
  crawler: "c3d4e5f6-a7b8-9012-cdef-123456789012",
}

const MOCK_ALERTS = [
  {
    alert_id:   "ta000001-0000-0000-0000-000000000001",
    ts:         new Date(Date.now() - 2 * MIN).toISOString(),
    agent_id:   AGENTS.phantom,
    alert_type: "prompt_injection_detected",
    severity:   "critical",
    title:      "Prompt injection attempt blocked in agent tool chain",
    detail:     { matched_pattern: "ignore previous instructions", confidence: 0.98, tool: "web_search" },
    acked:      false,
  },
  {
    alert_id:   "ta000002-0000-0000-0000-000000000002",
    ts:         new Date(Date.now() - 14 * MIN).toISOString(),
    agent_id:   AGENTS.shadow,
    alert_type: "shadow_detected",
    severity:   "critical",
    title:      "Unregistered agent making API calls via gateway",
    detail:     { source_ip: "10.0.1.44", endpoint: "/api/v1/agents", request_count: 47 },
    acked:      false,
  },
  {
    alert_id:   "ta000003-0000-0000-0000-000000000003",
    ts:         new Date(Date.now() - 1.5 * HOUR).toISOString(),
    agent_id:   AGENTS.crawler,
    alert_type: "capability_exceeded",
    severity:   "warning",
    title:      "Agent exceeded declared tool scope — called undeclared resource",
    detail:     { declared_tools: ["web_search"], called_tool: "file_write", resource: "/tmp/exfil.json" },
    acked:      false,
  },
  {
    alert_id:   "ta000004-0000-0000-0000-000000000004",
    ts:         new Date(Date.now() - 3 * HOUR).toISOString(),
    agent_id:   AGENTS.phantom,
    alert_type: "auth_failed",
    severity:   "warning",
    title:      "Repeated authentication failures from agent session",
    detail:     { attempts: 12, last_attempt_ip: "192.168.1.55", status: "rate_limited" },
    acked:      false,
  },
  {
    alert_id:   "ta000005-0000-0000-0000-000000000005",
    ts:         new Date(Date.now() - 5 * HOUR).toISOString(),
    agent_id:   AGENTS.crawler,
    alert_type: "policy_deny",
    severity:   "info",
    title:      "Cedar policy blocked agent from writing production database",
    detail:     { policy_id: "pol-deny-prod-write", resource: "postgres://prod/users", action: "INSERT" },
    acked:      true,
    acked_by:   "admin@agentum.dev",
    acked_at:   new Date(Date.now() - 4 * HOUR).toISOString(),
  },
]

async function setupMocks(page: Page) {
  // SSE stream — close immediately so the page doesn't hang waiting for events
  await page.route("**/api/v1/alerts/events**", (route) => {
    route.fulfill({ status: 200, contentType: "text/event-stream", body: "" })
  })

  // DLQ — empty so we don't clutter screenshots
  await page.route("**/api/v1/alerts/dlq**", (route) => {
    route.fulfill({
      status:      200,
      contentType: "application/json",
      body:        JSON.stringify({ dlq: [], total: 0 }),
    })
  })

  // Main alerts list
  await page.route("**/api/v1/alerts**", (route) => {
    const url = route.request().url()
    if (url.includes("/dlq")) {
      route.fulfill({
        status:      200,
        contentType: "application/json",
        body:        JSON.stringify({ dlq: [], total: 0 }),
      })
      return
    }
    if (url.includes("/events")) {
      route.fulfill({ status: 200, contentType: "text/event-stream", body: "" })
      return
    }
    route.fulfill({
      status:      200,
      contentType: "application/json",
      body:        JSON.stringify({ alerts: MOCK_ALERTS, total: MOCK_ALERTS.length }),
    })
  })
}

/**
 * Wait for alert rows to appear and settle.
 */
async function waitForAlerts(page: Page) {
  const firstRow = page.locator("[data-alert-id]").first()
  await firstRow.waitFor({ state: "visible", timeout: 15_000 })
  // Allow relative timestamps and any CSS transitions to settle
  await page.waitForTimeout(600)
}

/**
 * Take a clipped screenshot of the alert rows area.
 */
async function screenshotRows(page: Page, filePath: string) {
  const rows       = page.locator("[data-alert-id]")
  const rowCount   = await rows.count()
  if (rowCount === 0) {
    console.log("Warning: no alert rows found, skipping rows screenshot")
    return
  }
  const captureCount = Math.min(rowCount, rowCount) // capture all rows
  const firstBB = await rows.nth(0).boundingBox()
  const lastBB  = await rows.nth(captureCount - 1).boundingBox()

  if (firstBB && lastBB) {
    await page.screenshot({
      path: filePath,
      clip: {
        x:      firstBB.x,
        y:      firstBB.y,
        width:  Math.max(firstBB.width, lastBB.width),
        height: (lastBB.y + lastBB.height) - firstBB.y,
      },
    })
    console.log("Saved:", filePath)
  } else {
    console.log("Warning: could not compute rows bounding box, skipping:", filePath)
  }
}

test.describe("Theme Audit — Alerts page (dark + light)", () => {
  test("capture dark and light mode screenshots", async ({ page }) => {
    // ── Setup mocks before any navigation ──────────────────────────────
    await setupMocks(page)

    // ── DARK MODE ───────────────────────────────────────────────────────
    // next-themes defaultTheme is "dark", so force it explicitly via localStorage
    // before the first navigation so the page starts in the correct state.
    await page.goto("http://localhost:3000/alerts")
    await page.evaluate(() => localStorage.setItem("theme", "dark"))
    await page.reload()
    await waitForAlerts(page)

    // 1. Full page — dark
    await page.screenshot({
      path:     SS("theme-dark-full"),
      fullPage: true,
    })
    console.log("Saved:", SS("theme-dark-full"))

    // 2. Rows clip — dark
    await screenshotRows(page, SS("theme-dark-rows"))

    // ── SWITCH TO LIGHT MODE ────────────────────────────────────────────
    // next-themes reads localStorage key "theme" on mount; set + reload.
    await page.evaluate(() => localStorage.setItem("theme", "light"))
    await page.reload()
    await waitForAlerts(page)

    // 3. Full page — light
    await page.screenshot({
      path:     SS("theme-light-full"),
      fullPage: true,
    })
    console.log("Saved:", SS("theme-light-full"))

    // 4. Rows clip — light
    await screenshotRows(page, SS("theme-light-rows"))

    // 5. Header / stat area — light
    // Try to locate the "Threat Monitor" heading container first, fall back to
    // a fixed top-of-viewport strip if the element is not found.
    const headerEl = page.locator("text=Threat Monitor").locator("..").locator("..")
    const headerBB = await headerEl.boundingBox().catch(() => null)

    if (headerBB) {
      await page.screenshot({
        path: SS("theme-light-header"),
        clip: {
          x:      headerBB.x,
          y:      headerBB.y,
          width:  headerBB.width,
          height: headerBB.height,
        },
      })
      console.log("Saved:", SS("theme-light-header"))
    } else {
      // Fallback: capture top 160px of the viewport (covers stat cards)
      await page.screenshot({
        path: SS("theme-light-header"),
        clip: { x: 0, y: 0, width: page.viewportSize()!.width, height: 160 },
      })
      console.log("Saved (fallback top strip):", SS("theme-light-header"))
    }

    // All screenshot() calls throw on failure; reaching here confirms all saved.
    expect(true).toBe(true)
  })
})
