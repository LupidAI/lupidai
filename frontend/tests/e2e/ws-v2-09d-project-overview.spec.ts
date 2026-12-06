/**
 * WS-V2-09d-phase-b — Project home overview content overhaul.
 *
 * Asserts the new project-home shape:
 *   - 4-stat grid at top with testids
 *     `stat-card-{sessions|policy|hitl|users}`.
 *   - Allow vs deny chart renders an SVG (Recharts) in its card body.
 *   - Live audit stream card renders ≥1 timeline row when audit events
 *     exist (we stub one event for the assertion).
 *   - Inline HITL queue renders approve + deny buttons when at least one
 *     pending request exists. Also asserts the empty-state path.
 *   - Integrations status preview renders ≥1 row from the catalog.
 *
 * Mocks the project shell with the standard helpers; stubs the per-card
 * routes with deterministic shapes.
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const STUB_AGENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
const STUB_PROJECT = "prj_chatbot"

async function stubOverviewRoutes(
  page: Page,
  opts: { hitlPending: number; auditEvents: number },
) {
  // HITL — N pending requests for the project.
  const hitlRequests = Array.from({ length: opts.hitlPending }, (_, i) => ({
    request_id: `req_${i}`,
    agent_id: STUB_AGENT,
    tenant_id: "tnt_demo",
    workspace_id: "ws_acme",
    project_id: STUB_PROJECT,
    action: "shell.exec",
    resource: `/tmp/file_${i}`,
    context: {},
    created_at: new Date(Date.now() - (i + 1) * 60_000).toISOString(),
    status: "pending",
  }))
  await page.route("**/api/v1/hitl/requests**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ requests: hitlRequests }),
    })
  })

  // Audit — both the audit-stream card and the allow/deny chart hit
  // `/api/v1/audit`. We return the same N events to satisfy both. Mix of
  // allow + deny so the chart has both series.
  const auditEvents = Array.from({ length: opts.auditEvents }, (_, i) => ({
    event_id: `ev_${i.toString().padStart(4, "0")}`,
    event_type: "policy_decision",
    log_timestamp: new Date(Date.now() - i * 60_000).toISOString(),
    ts: new Date(Date.now() - i * 60_000).toISOString(),
    tenant_id: "tnt_demo",
    agent_id: STUB_AGENT,
    session_id: "sess",
    actor: "agent",
    tool: "bash",
    resource: "/etc/passwd",
    outcome: i % 2 === 0 ? "allow" : "deny",
    risk_score: 0.3,
  }))
  await page.route(
    (url) => url.pathname.startsWith("/api/v1/audit") && !url.pathname.includes("/audit/"),
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          events: auditEvents,
          total: auditEvents.length,
          offset: 0,
        }),
      })
    },
  )

  // Sessions — for the live-sessions stat.
  await page.route("**/api/v1/sessions**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ sessions: [], total: 3 }),
    })
  })

  // Alerts — leave default (empty).
  // Addon catalog — return one entry that matches the stub effective-addons
  // map so the integrations preview has a labeled row.
  await page.route("**/api/v1/addons/catalog**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        addons: [
          {
            id: "addon.audit.core",
            name: "Audit Core",
            description: "Audit log capture for the project.",
            kind: "managed",
            allowed_scopes: ["project", "workspace", "tenant"],
            default_state: "enabled",
            requires: [],
            recommended_for_archetypes: [],
            category: "observability",
            tagline: "Captures audit events.",
            icon_name: "ClipboardList",
            tier_required: null,
            documentation_url: null,
            vendor: "Lupid",
          },
        ],
      }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("project home renders the 4-stat grid with all testids", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubOverviewRoutes(page, { hitlPending: 2, auditEvents: 4 })

  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-home-chatbot")).toBeVisible({
    timeout: 15_000,
  })

  await expect(page.getByTestId("stat-grid")).toBeVisible()
  await expect(page.getByTestId("stat-card-sessions")).toBeVisible()
  await expect(page.getByTestId("stat-card-policy")).toBeVisible()
  await expect(page.getByTestId("stat-card-hitl")).toBeVisible()
  await expect(page.getByTestId("stat-card-users")).toBeVisible()
})

test("project home renders the allow/deny chart SVG", async ({ page }) => {
  await mockProjectShell(page)
  await stubOverviewRoutes(page, { hitlPending: 0, auditEvents: 10 })

  await page.goto(projectUrl("/"))
  const chartBody = page.getByTestId("allow-deny-chart-body")
  await expect(chartBody).toBeVisible({ timeout: 15_000 })
  // Recharts mounts an SVG inside the ResponsiveContainer once data lands.
  await expect(chartBody.locator("svg")).toBeVisible({ timeout: 15_000 })
})

test("audit stream card renders timeline rows when events exist", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubOverviewRoutes(page, { hitlPending: 0, auditEvents: 5 })

  await page.goto(projectUrl("/"))
  await expect(
    page.getByTestId("dashboard-card-audit-stream"),
  ).toBeVisible({ timeout: 15_000 })
  await expect(
    page.getByTestId("audit-stream-list").getByTestId("audit-stream-row").first(),
  ).toBeVisible({ timeout: 15_000 })
})

test("inline HITL queue renders approve + deny buttons when pending", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubOverviewRoutes(page, { hitlPending: 2, auditEvents: 0 })

  await page.goto(projectUrl("/"))
  await expect(
    page.getByTestId("dashboard-card-inline-hitl-queue"),
  ).toBeVisible({ timeout: 15_000 })
  await expect(
    page.getByTestId("hitl-queue-list").getByTestId("hitl-queue-row").first(),
  ).toBeVisible({ timeout: 15_000 })
  // First pending request id == req_0.
  await expect(
    page.getByTestId("hitl-queue-approve-req_0"),
  ).toBeVisible()
  await expect(
    page.getByTestId("hitl-queue-deny-req_0"),
  ).toBeVisible()
})

test("inline HITL queue shows empty state when no pending requests", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubOverviewRoutes(page, { hitlPending: 0, auditEvents: 0 })

  await page.goto(projectUrl("/"))
  await expect(
    page.getByTestId("dashboard-card-inline-hitl-queue"),
  ).toBeVisible({ timeout: 15_000 })
  await expect(page.getByTestId("hitl-queue-empty")).toBeVisible()
})

test("integrations preview renders at least one row from the catalog", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubOverviewRoutes(page, { hitlPending: 0, auditEvents: 0 })

  await page.goto(projectUrl("/"))
  await expect(
    page.getByTestId("dashboard-card-integrations-preview"),
  ).toBeVisible({ timeout: 15_000 })
  await expect(
    page
      .getByTestId("integrations-preview-list")
      .getByTestId("integrations-preview-row")
      .first(),
  ).toBeVisible({ timeout: 15_000 })
})
