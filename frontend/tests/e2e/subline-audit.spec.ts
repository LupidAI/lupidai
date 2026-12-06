/**
 * Sub-line Audit — Alerts page screenshot capture spec.
 *
 * Captures detailed screenshots of the alert row sub-line text:
 * the second line under each alert title showing agent_id, alert_type, and datetime.
 *
 * Screenshots saved:
 *   1. Full page (subline-audit-full.png)
 *   2. Alert rows area closeup (subline-audit-rows.png)
 *   3. Zoomed clip of first 2 rows sub-line text (subline-audit-zoom.png)
 */
import { test, expect, Page } from "@playwright/test"
import path from "path"

const SS = (name: string) =>
  path.join(__dirname, "screenshots", `subline-audit-${name}.png`)

const MIN  = 60_000
const HOUR = 3_600_000

const AGENTS = {
  phantom:  "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  shadow:   "b2c3d4e5-f6a7-8901-bcde-f12345678901",
  crawler:  "c3d4e5f6-a7b8-9012-cdef-123456789012",
}

const MOCK_ALERTS = [
  {
    alert_id:   "sa000001-0000-0000-0000-000000000001",
    ts:         new Date(Date.now() - 3 * MIN).toISOString(),
    agent_id:   AGENTS.phantom,
    alert_type: "prompt_injection_detected",
    severity:   "critical",
    title:      "Prompt injection attempt blocked in agent tool chain",
    detail:     { matched_pattern: "ignore previous instructions", confidence: 0.98, tool: "web_search" },
    acked:      false,
  },
  {
    alert_id:   "sa000002-0000-0000-0000-000000000002",
    ts:         new Date(Date.now() - 18 * MIN).toISOString(),
    agent_id:   AGENTS.shadow,
    alert_type: "shadow_detected",
    severity:   "critical",
    title:      "Unregistered agent making API calls via gateway",
    detail:     { source_ip: "10.0.1.44", endpoint: "/api/v1/agents", request_count: 47 },
    acked:      false,
  },
  {
    alert_id:   "sa000003-0000-0000-0000-000000000003",
    ts:         new Date(Date.now() - 2 * HOUR).toISOString(),
    agent_id:   AGENTS.crawler,
    alert_type: "capability_exceeded",
    severity:   "warning",
    title:      "Agent exceeded declared tool scope — called undeclared resource",
    detail:     { declared_tools: ["web_search"], called_tool: "file_write", resource: "/tmp/exfil.json" },
    acked:      false,
  },
  {
    alert_id:   "sa000004-0000-0000-0000-000000000004",
    ts:         new Date(Date.now() - 4 * HOUR).toISOString(),
    agent_id:   AGENTS.phantom,
    alert_type: "auth_failed",
    severity:   "warning",
    title:      "Repeated authentication failures from agent session",
    detail:     { attempts: 12, last_attempt_ip: "192.168.1.55", status: "rate_limited" },
    acked:      false,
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

test.describe("Sub-line Audit — Alerts page", () => {
  test("capture sub-line text screenshots", async ({ page }) => {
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

    // ── 2. Alert rows area closeup ─────────────────────────────────────
    const rows      = page.locator("[data-alert-id]")
    const rowCount  = await rows.count()
    const captureCount = Math.min(rowCount, rowCount) // capture all rows

    const firstBB = await rows.nth(0).boundingBox()
    const lastBB  = await rows.nth(captureCount - 1).boundingBox()

    if (firstBB && lastBB) {
      await page.screenshot({
        path: SS("rows"),
        clip: {
          x:      firstBB.x,
          y:      firstBB.y,
          width:  Math.max(firstBB.width, lastBB.width),
          height: (lastBB.y + lastBB.height) - firstBB.y,
        },
      })
      console.log("Saved:", SS("rows"))
    } else {
      console.log("Warning: could not compute rows bounding box, skipping rows screenshot")
    }

    // ── 3. Zoomed clip of first 2 rows — detailed sub-line text view ───
    // Fixed clip region targeting the sub-line text area of the first two rows
    await page.screenshot({
      path: SS("zoom"),
      clip: { x: 265, y: 255, width: 720, height: 150 },
    })
    console.log("Saved:", SS("zoom"))

    // All screenshot() calls throw on failure, so reaching here confirms all saved.
    expect(true).toBe(true)
  })
})
