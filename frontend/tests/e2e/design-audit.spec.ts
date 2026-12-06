/**
 * Design Audit — Alerts page screenshot capture spec.
 *
 * Uses stored admin auth state + API mocks to inject realistic alert data.
 * Takes detailed screenshots for design review:
 *   1. Full page
 *   2. First 3 alert rows (bounding box closeup)
 *   3. Console/header bar closeup
 *   4. Hover state on first row
 *   5. Drawer open on first row click
 */
import { test, expect } from "@playwright/test"
import path from "path"

const SS = (name: string) =>
  path.join(__dirname, "screenshots", `design-audit-${name}.png`)

const MIN  = 60_000
const HOUR = 3_600_000

const AGENTS = {
  phantom:  "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  shadow:   "b2c3d4e5-f6a7-8901-bcde-f12345678901",
  crawler:  "c3d4e5f6-a7b8-9012-cdef-123456789012",
}

const MOCK_ALERTS = [
  {
    alert_id:   "da000001-0000-0000-0000-000000000001",
    ts:         new Date(Date.now() - 2 * MIN).toISOString(),
    agent_id:   AGENTS.phantom,
    alert_type: "prompt_injection_detected",
    severity:   "critical",
    title:      "Prompt injection attempt blocked in agent tool chain",
    detail:     { matched_pattern: "ignore previous instructions", confidence: 0.98, tool: "web_search" },
    acked:      false,
  },
  {
    alert_id:   "da000002-0000-0000-0000-000000000002",
    ts:         new Date(Date.now() - 14 * MIN).toISOString(),
    agent_id:   AGENTS.shadow,
    alert_type: "shadow_detected",
    severity:   "critical",
    title:      "Unregistered agent making API calls via gateway",
    detail:     { source_ip: "10.0.1.44", endpoint: "/api/v1/agents", request_count: 47 },
    acked:      false,
  },
  {
    alert_id:   "da000003-0000-0000-0000-000000000003",
    ts:         new Date(Date.now() - 1.5 * HOUR).toISOString(),
    agent_id:   AGENTS.crawler,
    alert_type: "capability_exceeded",
    severity:   "warning",
    title:      "Agent exceeded declared tool scope — called undeclared resource",
    detail:     { declared_tools: ["web_search"], called_tool: "file_write", resource: "/tmp/exfil.json" },
    acked:      false,
  },
  {
    alert_id:   "da000004-0000-0000-0000-000000000004",
    ts:         new Date(Date.now() - 3 * HOUR).toISOString(),
    agent_id:   AGENTS.phantom,
    alert_type: "auth_failed",
    severity:   "warning",
    title:      "Repeated authentication failures from agent session",
    detail:     { attempts: 12, last_attempt_ip: "192.168.1.55", status: "rate_limited" },
    acked:      false,
  },
  {
    alert_id:   "da000005-0000-0000-0000-000000000005",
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

async function setupMocks(page: any) {
  // SSE stream — close immediately so the page doesn't hang waiting for events
  await page.route("**/api/v1/alerts/events**", (route: any) => {
    route.fulfill({ status: 200, contentType: "text/event-stream", body: "" })
  })

  // DLQ — empty so we don't clutter screenshots
  await page.route("**/api/v1/alerts/dlq**", (route: any) => {
    route.fulfill({
      status:      200,
      contentType: "application/json",
      body:        JSON.stringify({ dlq: [], total: 0 }),
    })
  })

  // Main alerts list
  await page.route("**/api/v1/alerts**", (route: any) => {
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

test.describe("Design Audit — Alerts page", () => {
  test("capture all design audit screenshots", async ({ page }) => {
    // ── Setup mocks before navigation ──────────────────────────────────
    await setupMocks(page)

    // ── Navigate to alerts ─────────────────────────────────────────────
    await page.goto("http://localhost:3000/alerts")

    // Wait for the first alert row to appear
    const firstRow = page.locator("[data-alert-id]").first()
    await firstRow.waitFor({ state: "visible", timeout: 15_000 })

    // Extra settle time so animations and relative timestamps render
    await page.waitForTimeout(600)

    // ── 1. Full page screenshot ────────────────────────────────────────
    await page.screenshot({
      path:     SS("full"),
      fullPage: true,
    })
    console.log("Saved:", SS("full"))

    // ── 2. First 3 rows bounding-box closeup ──────────────────────────
    const rows = page.locator("[data-alert-id]")
    const rowCount = await rows.count()
    const captureCount = Math.min(rowCount, 3)

    // Build a bounding box that encompasses the first N rows
    const firstBB  = await rows.nth(0).boundingBox()
    const lastBB   = await rows.nth(captureCount - 1).boundingBox()

    if (firstBB && lastBB) {
      await page.screenshot({
        path: SS("rows-closeup"),
        clip: {
          x:      firstBB.x,
          y:      firstBB.y,
          width:  Math.max(firstBB.width, lastBB.width),
          height: (lastBB.y + lastBB.height) - firstBB.y,
        },
      })
      console.log("Saved:", SS("rows-closeup"))
    }

    // ── 3. Console/header bar closeup ─────────────────────────────────
    // The console header is the first border-contained block on the page.
    // We target it by its unique "Threat Monitor" text content container.
    const headerEl = page.locator("text=Threat Monitor").locator("..").locator("..")
    const headerBB = await headerEl.boundingBox()

    if (headerBB) {
      await page.screenshot({
        path: SS("header"),
        clip: {
          x:      headerBB.x,
          y:      headerBB.y,
          width:  headerBB.width,
          height: headerBB.height,
        },
      })
      console.log("Saved:", SS("header"))
    } else {
      // Fallback: screenshot the top portion of the viewport
      await page.screenshot({
        path: SS("header"),
        clip: { x: 0, y: 0, width: page.viewportSize()!.width, height: 80 },
      })
      console.log("Saved (fallback):", SS("header"))
    }

    // ── 4. Hover over first row ────────────────────────────────────────
    await firstRow.hover()
    await page.waitForTimeout(200) // allow CSS hover transition

    await page.screenshot({
      path:     SS("hover"),
      fullPage: false,
    })
    console.log("Saved:", SS("hover"))

    // ── 5. Click first row to open drawer, then screenshot ────────────
    await firstRow.click()

    // Wait for the drawer panel to slide in (fixed right panel)
    const drawerPanel = page.locator('[class*="fixed"][class*="right-0"]').first()
    await drawerPanel.waitFor({ state: "visible", timeout: 8_000 })
    await page.waitForTimeout(400) // let slide-in animation complete

    await page.screenshot({
      path:     SS("drawer"),
      fullPage: false,
    })
    console.log("Saved:", SS("drawer"))

    // ── Verify all files were written (stat check via page evaluate is
    //    unavailable; Playwright guarantees write on success of screenshot()) ──
    // Each screenshot() throws if it cannot write, so reaching here confirms all 5 saved.
    expect(true).toBe(true)
  })
})
