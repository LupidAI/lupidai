import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"
import path from "path"

// Uses stored admin auth (storageState from playwright.config.ts) + API mocks

const SS = (name: string) =>
  path.join(__dirname, "screenshots", `alerts-critique-${name}.png`)

// Inject realistic alert data into the mock so we see an actual alert list
async function mockAlerts(page: any) {
  await mockApi(page)
  await page.route("**/api/v1/alerts/events**", (route: any) => {
    // SSE mock — just close immediately
    route.fulfill({ status: 200, contentType: "text/event-stream", body: "" })
  })
  // DLQ route registered AFTER the general alerts route so it takes priority (Playwright LIFO)
  await page.route("**/api/v1/alerts**", (route: any) => {
    const url = route.request().url()
    if (url.includes("/dlq")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          dlq: [
            {
              alert_id: "dlq00001-0000-0000-0000-000000000001",
              ts: new Date(Date.now() - 3600000).toISOString(),
              webhook_url: "https://hooks.slack.com/services/T00/B00/abc123xyzlong",
              attempts: 3,
              last_error: "Connection timeout after 30s",
              next_retry: new Date(Date.now() + 300000).toISOString(),
            },
            {
              alert_id: "dlq00002-0000-0000-0000-000000000002",
              ts: new Date(Date.now() - 7200000).toISOString(),
              webhook_url: "https://alerts.pagerduty.com/integration/e2e/enqueue",
              attempts: 5,
              last_error: "HTTP 503 Service Unavailable",
              next_retry: null,
            },
          ],
          total: 2,
        }),
      })
      return
    }
    const MIN = 60_000, HOUR = 3_600_000
    // Agent clusters — some agents appear multiple times to populate the RELATED tab
    const AGENTS = {
      phantom:  "a1b2c3d4-e5f6-7890-abcd-ef1234567890",  // 3 alerts (cluster)
      shadow:   "b2c3d4e5-f6a7-8901-bcde-f12345678901",  // 2 alerts (cluster)
      crawler:  "c3d4e5f6-a7b8-9012-cdef-123456789012",
      sentinel: "d4e5f6a7-b8c9-0123-def0-234567890123",
      analyst:  "e5f6a7b8-c9d0-1234-ef01-345678901234",
      vault:    "f6a7b8c9-d0e1-2345-f012-456789012345",
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        alerts: [
          // ─── CRITICAL · phantom agent cluster ───────────────────
          {
            alert_id: "aa000001-0000-0000-0000-000000000001",
            ts: new Date(Date.now() - 2 * MIN).toISOString(),
            agent_id: AGENTS.phantom,
            alert_type: "prompt_injection_detected",
            severity: "critical",
            title: "Prompt injection attempt blocked in agent tool chain",
            detail: { matched_pattern: "ignore previous instructions", confidence: 0.98, tool: "web_search" },
            acked: false,
          },
          {
            alert_id: "aa000002-0000-0000-0000-000000000002",
            ts: new Date(Date.now() - 14 * MIN).toISOString(),
            agent_id: AGENTS.phantom,
            alert_type: "capability_exceeded",
            severity: "critical",
            title: "Agent read /etc/passwd outside declared filesystem scope",
            detail: { declared_tools: ["read_file"], called_tool: "read_file", resource: "/etc/passwd", policy: "deny-system-files" },
            acked: false,
          },
          {
            alert_id: "aa000003-0000-0000-0000-000000000003",
            ts: new Date(Date.now() - 38 * MIN).toISOString(),   // STALE for critical (>30m)
            agent_id: AGENTS.phantom,
            alert_type: "auth_failed",
            severity: "critical",
            title: "Agent token used from unexpected geolocation",
            detail: { expected_region: "us-east-1", seen_region: "cn-north-1", ip: "121.42.8.9" },
            acked: false,
          },
          // ─── CRITICAL · shadow agent cluster ────────────────────
          {
            alert_id: "bb000001-0000-0000-0000-000000000004",
            ts: new Date(Date.now() - 5 * MIN).toISOString(),
            agent_id: AGENTS.shadow,
            alert_type: "shadow_detected",
            severity: "critical",
            title: "Unregistered agent making API calls via gateway",
            detail: { source_ip: "10.0.1.44", endpoint: "/api/v1/agents", request_count: 47 },
            acked: false,
          },
          {
            alert_id: "bb000002-0000-0000-0000-000000000005",
            ts: new Date(Date.now() - 2.5 * HOUR).toISOString(),  // OVERDUE for critical (>2h)
            agent_id: AGENTS.shadow,
            alert_type: "prompt_injection_detected",
            severity: "critical",
            title: "Shadow agent attempted data exfiltration via tool call",
            detail: { tool: "http_post", destination: "https://pastebin.com", payload_size: 14200 },
            acked: false,
          },
          // ─── WARNING ─────────────────────────────────────────────
          {
            alert_id: "cc000001-0000-0000-0000-000000000006",
            ts: new Date(Date.now() - 15 * MIN).toISOString(),
            agent_id: AGENTS.crawler,
            alert_type: "capability_exceeded",
            severity: "warning",
            title: "Agent exceeded declared tool scope — called undeclared resource",
            detail: { declared_tools: ["web_search"], called_tool: "file_write", resource: "/tmp/exfil.json" },
            acked: false,
          },
          {
            alert_id: "cc000002-0000-0000-0000-000000000007",
            ts: new Date(Date.now() - 30 * MIN).toISOString(),
            agent_id: AGENTS.sentinel,
            alert_type: "auth_failed",
            severity: "warning",
            title: "Repeated authentication failures from agent session",
            detail: { attempts: 12, last_attempt_ip: "192.168.1.55", status: "rate_limited" },
            acked: false,
          },
          {
            alert_id: "cc000003-0000-0000-0000-000000000008",
            ts: new Date(Date.now() - 1.2 * HOUR).toISOString(),  // STALE for warning (>2h threshold, not yet)
            agent_id: AGENTS.crawler,
            alert_type: "policy_deny",
            severity: "warning",
            title: "Cedar policy blocked agent from writing production database",
            detail: { policy_id: "pol-deny-prod-write", resource: "postgres://prod/users", action: "INSERT" },
            acked: false,
          },
          {
            alert_id: "cc000004-0000-0000-0000-000000000009",
            ts: new Date(Date.now() - 3 * HOUR).toISOString(),    // STALE for warning (>2h)
            agent_id: AGENTS.analyst,
            alert_type: "data_redacted",
            severity: "warning",
            title: "High-volume PII redaction triggered — potential data scraping",
            detail: { redacted_fields: ["email", "ssn", "phone", "dob"], count: 382, context: "bulk_export" },
            acked: false,
          },
          // ─── INFO ─────────────────────────────────────────────────
          {
            alert_id: "dd000001-0000-0000-0000-000000000010",
            ts: new Date(Date.now() - 2 * HOUR).toISOString(),
            agent_id: AGENTS.analyst,
            alert_type: "data_redacted",
            severity: "info",
            title: "PII redaction triggered during LLM response processing",
            detail: { redacted_fields: ["email", "ssn"], context: "customer_support_response" },
            acked: false,
          },
          {
            alert_id: "dd000002-0000-0000-0000-000000000011",
            ts: new Date(Date.now() - 4 * HOUR).toISOString(),
            agent_id: AGENTS.vault,
            alert_type: "policy_deny",
            severity: "info",
            title: "Cedar policy denied agent read access to vault secret",
            detail: { policy_id: "pol-vault-prod-readonly", resource: "vault://prod/stripe-key", action: "read" },
            acked: false,
          },
          // ─── RESOLVED (acked) ────────────────────────────────────
          {
            alert_id: "ee000001-0000-0000-0000-000000000012",
            ts: new Date(Date.now() - 6 * HOUR).toISOString(),
            agent_id: AGENTS.vault,
            alert_type: "shadow_detected",
            severity: "critical",
            title: "Unregistered agent attempted vault secret enumeration",
            detail: { endpoint: "/api/v1/vault/list", attempts: 3 },
            acked: true,
            acked_by: "soc-lead@company.com",
            acked_at: new Date(Date.now() - 5 * HOUR).toISOString(),
          },
          {
            alert_id: "ee000002-0000-0000-0000-000000000013",
            ts: new Date(Date.now() - 8 * HOUR).toISOString(),
            agent_id: AGENTS.sentinel,
            alert_type: "capability_exceeded",
            severity: "warning",
            title: "Agent invoked network tool without declared capability",
            detail: { tool: "tcp_connect", host: "10.5.0.2", port: 22 },
            acked: true,
            acked_by: "sre-team@company.com",
            acked_at: new Date(Date.now() - 7 * HOUR).toISOString(),
          },
          {
            alert_id: "ee000003-0000-0000-0000-000000000014",
            ts: new Date(Date.now() - 12 * HOUR).toISOString(),
            agent_id: AGENTS.crawler,
            alert_type: "policy_deny",
            severity: "info",
            title: "Cedar policy denied agent resource access",
            detail: { policy_id: "pol-deny-prod-write", resource: "s3://prod-bucket", action: "write" },
            acked: true,
            acked_by: "sre-team@company.com",
            acked_at: new Date(Date.now() - 11 * HOUR).toISOString(),
          },
        ],
        total: 14,
        unacked_count: 11,
      }),
    })
  })
}

test.describe("Alerts page — visual critique", () => {

  test("full-page screenshot at analyst viewport", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(800)
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.screenshot({ path: SS("01-full-1440"), fullPage: true })
    await page.screenshot({ path: SS("01-fold-1440"), fullPage: false })
    console.log("✓ Full page captured at 1440×900")
  })

  test("laptop viewport (1280×800)", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.screenshot({ path: SS("02-fold-1280"), fullPage: false })
  })

  test("header closeup — threat counters + live indicator", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    // Capture header section
    const header = page.locator("div").filter({ hasText: /Threat Monitor/i }).first()
    if (await header.count() > 0) {
      await header.screenshot({ path: SS("03-header-closeup") })
    }
    console.log("✓ Header captured")
  })

  test("alert row closeup — 2-line layout", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    const rows = page.locator("[data-alert-id]")
    const count = await rows.count()
    console.log(`Alert rows found: ${count}`)
    if (count > 0) {
      await rows.first().screenshot({ path: SS("04-row-critical-closeup") })
      if (count > 2) await rows.nth(2).screenshot({ path: SS("04-row-warning-closeup") })
      if (count > 4) await rows.nth(4).screenshot({ path: SS("04-row-info-closeup") })
    }
  })

  test("expand row detail panel", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    const rows = page.locator("[data-alert-id]")
    if (await rows.count() > 0) {
      // Click the row itself (not a button inside it) to open the detail drawer
      await rows.first().click({ position: { x: 200, y: 20 } })
      await page.waitForTimeout(400)
      await page.screenshot({ path: SS("05-detail-expanded"), fullPage: false })
    }
  })

  test("hover states + interaction", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    const rows = page.locator("[data-alert-id]")
    if (await rows.count() > 0) {
      await rows.nth(1).hover()
      await page.screenshot({ path: SS("06-row-hover") })
    }

    // Keyboard focus via click
    await rows.first().click()
    await page.screenshot({ path: SS("06-row-focused") })
  })

  test("filter interactions", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    // Click CRITICAL filter pill (use data-testid for reliability)
    await page.locator("[data-testid='severity-filter-critical']").click()
    await page.waitForTimeout(300)
    await page.screenshot({ path: SS("07-filter-critical") })

    // Activate search via keyboard shortcut
    await page.keyboard.press("Escape")
    await page.keyboard.press("/")
    await page.waitForTimeout(200)
    await page.screenshot({ path: SS("07-search-focused") })
    await page.keyboard.type("injection")
    await page.waitForTimeout(300)
    await page.screenshot({ path: SS("07-search-typed") })
    await page.keyboard.press("Escape")
  })

  test("empty state", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    await page.keyboard.press("/")
    await page.waitForTimeout(200)
    await page.keyboard.type("xyzzy_no_match_zzz")
    await page.waitForTimeout(400)
    await page.screenshot({ path: SS("08-empty-state") })
    await page.keyboard.press("Escape")
  })

  test("DLQ section toggle", async ({ page }) => {
    await mockAlerts(page)
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    await page.waitForTimeout(600)
    await page.setViewportSize({ width: 1440, height: 900 })

    // DLQ toggle button shows text "show" (collapses to "hide" when open)
    const dlqSection = page.locator(".border.border-border\\/20").last()
    const dlqBtn = dlqSection.getByRole("button").filter({ hasText: /show|hide/i }).first()
    if (await dlqBtn.count() > 0) {
      await dlqBtn.click()
      await page.waitForTimeout(600)
      await page.screenshot({ path: SS("09-dlq-open"), fullPage: true })
    }
  })

  test("compare other dashboard pages (design language reference)", async ({ page }) => {
    await mockApi(page)
    await page.setViewportSize({ width: 1440, height: 900 })
    // WS-30a: /agents and /shadow removed — pages deleted by WS-30.
    const pages = [
      { url: "/sessions",   name: "ref-sessions" },
      { url: "/hitl",       name: "ref-hitl"     },
      { url: "/audit",      name: "ref-audit"    },
    ]
    for (const p of pages) {
      await page.goto(p.url)
      await page.waitForLoadState("networkidle")
      await page.waitForTimeout(600)
      await page.screenshot({ path: SS(p.name) })
    }
  })

})
