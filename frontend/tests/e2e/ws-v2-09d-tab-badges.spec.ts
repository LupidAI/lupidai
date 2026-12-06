/**
 * WS-V2-09d-phase-a Fix 4 — Tab badges (30s poll).
 *
 * Assertions:
 *   - At a project with unacked alerts + pending HITL + active sessions,
 *     the Alerts (crit tone), HITL (warn tone), and Sessions (neutral tone)
 *     tabs render badge pills with the counts. Counts > 0 always render.
 *   - The Members tab at workspace scope renders a neutral-tone count
 *     when `workspace.member_count > 0`.
 *   - When all counts are zero, no badges render (graceful empty).
 */
import { test, expect, type Page } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

async function stubProjectBadgeRoutes(
  page: Page,
  opts: { alerts: number; hitlPending: number; sessionsActive: number },
) {
  // Alerts list (the badges hook calls `api.alerts.list({...acked:false})`).
  await page.route("**/api/v1/alerts**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        alerts: [],
        total: opts.alerts,
        unacked_count: opts.alerts,
      }),
    })
  })
  // HITL list (filter to "pending" for the project's agent_id).
  const agentId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
  const hitlRequests = Array.from({ length: opts.hitlPending }, (_, i) => ({
    request_id: `req_${i}`,
    agent_id: agentId,
    tenant_id: "tnt_demo",
    workspace_id: "ws_acme",
    project_id: "prj_chatbot",
    action: "shell.exec",
    resource: "/tmp",
    context: {},
    created_at: "2026-05-20T00:00:00Z",
    status: "pending",
  }))
  await page.route("**/api/v1/hitl/requests**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ requests: hitlRequests }),
    })
  })
  // Sessions list — filter status=active.
  await page.route("**/api/v1/sessions**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        sessions: [],
        total: opts.sessionsActive,
      }),
    })
  })
}

// The project tab strip and the workspace Members count badge were retired by
// the UX overhaul: Sessions is now an Activity sub-tab (not on the project
// Overview) and badges live on the sidebar rows. Rewrite against the sidebar.
test.skip(true, "retired chrome (W2-T5) — rewrite against sidebar + SectionTabs")

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("project tabs — Alerts, HITL, Sessions badges render with counts", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubProjectBadgeRoutes(page, {
    alerts: 4,
    hitlPending: 2,
    sessionsActive: 7,
  })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Alerts tab — crit tone, count 4.
  const alertsTab = page.getByTestId("project-tab-alerts")
  await expect(alertsTab).toBeVisible()
  await expect(alertsTab.getByTestId("tab-badge")).toBeVisible({ timeout: 5_000 })
  await expect(alertsTab.getByTestId("tab-badge")).toHaveAttribute("data-tone", "crit")
  await expect(alertsTab.getByTestId("tab-badge")).toContainText("4")

  // HITL tab — warn tone, count 2.
  const hitlTab = page.getByTestId("project-tab-hitl")
  await expect(hitlTab.getByTestId("tab-badge")).toBeVisible({ timeout: 5_000 })
  await expect(hitlTab.getByTestId("tab-badge")).toHaveAttribute("data-tone", "warn")
  await expect(hitlTab.getByTestId("tab-badge")).toContainText("2")

  // Sessions tab — neutral tone, count 7.
  const sessionsTab = page.getByTestId("project-tab-sessions")
  await expect(sessionsTab.getByTestId("tab-badge")).toBeVisible({ timeout: 5_000 })
  await expect(sessionsTab.getByTestId("tab-badge")).toHaveAttribute("data-tone", "neutral")
  await expect(sessionsTab.getByTestId("tab-badge")).toContainText("7")
})

test("project tabs — zero counts render no badges", async ({ page }) => {
  await mockProjectShell(page)
  await stubProjectBadgeRoutes(page, {
    alerts: 0,
    hitlPending: 0,
    sessionsActive: 0,
  })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // No badges anywhere when all counts are zero.
  await expect(
    page.getByTestId("project-tab-alerts").getByTestId("tab-badge"),
  ).toHaveCount(0)
  await expect(
    page.getByTestId("project-tab-hitl").getByTestId("tab-badge"),
  ).toHaveCount(0)
  await expect(
    page.getByTestId("project-tab-sessions").getByTestId("tab-badge"),
  ).toHaveCount(0)
})

test("workspace Members tab — neutral count badge from member_count", async ({
  page,
}) => {
  await mockProjectShell(page) // member_count: 7 in the stub
  await page.goto("/workspaces/ws_acme")
  await expect(page.getByTestId("workspace-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  const membersTab = page.getByTestId("workspace-tab-members")
  await expect(membersTab).toBeVisible()
  await expect(membersTab.getByTestId("tab-badge")).toBeVisible({ timeout: 5_000 })
  await expect(membersTab.getByTestId("tab-badge")).toHaveAttribute(
    "data-tone",
    "neutral",
  )
  await expect(membersTab.getByTestId("tab-badge")).toContainText("7")
})
