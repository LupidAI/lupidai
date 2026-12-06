/**
 * RBAC tests — verify that action buttons appear/disappear based on role.
 *
 * Strategy: use the admin session cookie (from storageState) to pass the
 * server-side proxy, then intercept /api/auth/me client-side to simulate
 * different roles. PermissionGate renders purely from the client-side
 * useAuth() hook, so this accurately tests role-gated UI.
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsViewer, mockAuthAsOperator, mockProjectShell, projectUrl } from "./helpers/api-mock"

// ── Viewer role ─────────────────────────────────────────────────────────────

test.describe("viewer role", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
  })

  test("project home — Onboard agent CTA is hidden", async ({ page }) => {
    await mockProjectShell(page, { agentId: null })
    await page.goto(projectUrl(""))
    await page.waitForLoadState("networkidle")
    // ProjectAgentOnboard is admin-only; viewer should not see the CTA.
    await expect(page.getByTestId("project-onboard-cta")).not.toBeVisible()
  })

  test("alerts page — Ack button is hidden", async ({ page }) => {
    // Seed an unacked alert
    await page.route("**/api/v1/alerts**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          alerts: [{
            alert_id: "al_1", agent_id: "ag_1", alert_type: "anomaly_detected",
            severity: "critical", title: "Test Alert", ts: new Date().toISOString(), acked: false,
          }],
          total: 1,
        }),
      })
    })
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    // Ack button requires operator — viewer should not see it
    await expect(page.getByRole("button", { name: /ack/i })).not.toBeVisible()
  })

  test("hitl page — Approve/Deny buttons are hidden", async ({ page }) => {
    await page.route("**/api/v1/hitl**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          requests: [{
            request_id: "req_1", agent_id: "ag_1", action: "http.post",
            resource: "api.stripe.com", status: "pending",
            created_at: new Date().toISOString(),
          }],
          total: 1,
        }),
      })
    })
    await page.goto("/hitl")
    await page.waitForLoadState("networkidle")
    await expect(page.getByRole("button", { name: /approve/i })).not.toBeVisible()
    await expect(page.getByRole("button", { name: /deny/i })).not.toBeVisible()
    // Fallback text should be shown
    await expect(page.getByText(/operator role required/i)).toBeVisible()
  })

  // TODO(WS-FE-COVERAGE): /shadow page removed by WS-30.
  test.skip("shadow page — Promote button is hidden", async ({ page }) => {
    await page.route("**/api/v1/shadow**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          shadow_agents: [{
            shadow_id: "sh_1", source_ip: "10.0.0.1", detected_framework: "openai",
            endpoint: "/v1/chat/completions", request_count: 42,
            first_seen: new Date().toISOString(), last_seen: new Date().toISOString(), promoted: false,
          }],
          total: 1,
        }),
      })
    })
    await page.goto("/shadow")
    await page.waitForLoadState("networkidle")
    await expect(page.getByRole("button", { name: /promote/i })).not.toBeVisible()
  })

  // TODO(WS-FE-COVERAGE): /settings/users page removed by WS-30. Operator
  // management moved to /tenant/operators; re-gate the access-denied test
  // against that route once the role-gating shape is confirmed.
  test.skip("settings/users — shows access-denied message", async ({ page }) => {
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
    await expect(page.getByText(/admin role required/i)).toBeVisible()
  })

  test("sidebar — Settings section is hidden", async ({ page }) => {
    await page.goto("/")
    await page.waitForLoadState("networkidle")
    await expect(page.getByText("Dashboard Users")).not.toBeVisible()
  })
})

// ── Operator role ────────────────────────────────────────────────────────────

test.describe("operator role", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
  })

  test("project home — Onboard agent CTA is hidden", async ({ page }) => {
    await mockProjectShell(page, { agentId: null })
    await page.goto(projectUrl(""))
    await page.waitForLoadState("networkidle")
    // ProjectAgentOnboard is admin-only; operator should not see the CTA.
    await expect(page.getByTestId("project-onboard-cta")).not.toBeVisible()
  })

  test("alerts page — Ack button is visible", async ({ page }) => {
    await page.route("**/api/v1/alerts**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          alerts: [{
            alert_id: "al_1", agent_id: "ag_1", alert_type: "anomaly_detected",
            severity: "critical", title: "Test Alert", ts: new Date().toISOString(), acked: false,
          }],
          total: 1,
        }),
      })
    })
    await page.goto("/alerts")
    await page.waitForLoadState("networkidle")
    // Operator can resolve alerts
    await expect(page.getByRole("button", { name: /resolve/i }).first()).toBeVisible()
  })

  test("hitl page — Approve/Deny buttons are visible", async ({ page }) => {
    await page.route("**/api/v1/hitl**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          requests: [{
            request_id: "req_1", agent_id: "ag_1", action: "http.post",
            resource: "api.stripe.com", status: "pending",
            created_at: new Date().toISOString(),
          }],
          total: 1,
        }),
      })
    })
    await page.goto("/hitl")
    await page.waitForLoadState("networkidle")
    await expect(page.getByRole("button", { name: /approve/i }).first()).toBeVisible()
    await expect(page.getByRole("button", { name: /deny/i }).first()).toBeVisible()
  })

  // TODO(WS-FE-COVERAGE): /shadow page removed by WS-30 (see viewer-role block above).
  test.skip("shadow page — Promote button is hidden (admin-only)", async ({ page }) => {
    await page.route("**/api/v1/shadow**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          shadow_agents: [{
            shadow_id: "sh_1", source_ip: "10.0.0.1", detected_framework: "openai",
            endpoint: "/v1/chat/completions", request_count: 42,
            first_seen: new Date().toISOString(), last_seen: new Date().toISOString(), promoted: false,
          }],
          total: 1,
        }),
      })
    })
    await page.goto("/shadow")
    await page.waitForLoadState("networkidle")
    // Promote is admin-only; operator cannot see it
    await expect(page.getByRole("button", { name: /promote/i })).not.toBeVisible()
  })

  // TODO(WS-FE-COVERAGE): /settings/users page removed by WS-30 (see viewer-role block above).
  test.skip("settings/users — shows access-denied message", async ({ page }) => {
    await page.goto("/settings/users")
    await page.waitForLoadState("networkidle")
    await expect(page.getByText(/admin role required/i)).toBeVisible()
  })
})

