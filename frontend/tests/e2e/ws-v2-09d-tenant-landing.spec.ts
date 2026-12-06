/**
 * WS-V2-09d-phase-c — Tenant landing reshape.
 *
 * Asserts:
 *   - The outer wrapper preserves `data-testid="tenant-overview"`.
 *   - `<TenantStatStrip>` renders 3 stat tiles (the spec originally
 *     drafted 4; the "Active operators · 24h" tile was dropped because
 *     `Operator` has no `last_active` field — see WS-V2-09d-phase-c
 *     Stop conditions and the implementation commit message).
 *   - `<OperatorsTable>` renders one row per stubbed operator.
 *   - `<WorkspacesGridCard>` renders one card per stubbed workspace,
 *     each with both sparkline SVGs.
 */
import { test, expect, type Page } from "@playwright/test"

import { mockApi, mockAuthAsAdmin } from "./helpers/api-mock"

const NOW_ISO = "2026-05-20T00:00:00Z"

async function stubTenantRoutes(page: Page) {
  await page.route("**/api/v1/workspaces?include=all**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspaces: [
          {
            workspace_id: "ws_acme",
            name: "Acme",
            slug: "acme",
            description: "",
            cascade_tenant_admins: true,
            project_count: 4,
            member_count: 12,
            status: "healthy",
            tenant_id: "tnt_demo",
            created_at: NOW_ISO,
          },
          {
            workspace_id: "ws_globex",
            name: "Globex",
            slug: "globex",
            description: "",
            cascade_tenant_admins: false,
            project_count: 2,
            member_count: 5,
            status: "healthy",
            tenant_id: "tnt_demo",
            created_at: NOW_ISO,
          },
        ],
      }),
    }),
  )

  await page.route("**/api/v1/tenant/operators**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        operators: [
          {
            operator_id: "op_1",
            tenant_id: "tnt_demo",
            email: "admin@lupid.local",
            full_name: "Demo Admin",
            role: "admin",
            is_active: true,
            created_at: NOW_ISO,
            updated_at: NOW_ISO,
          },
          {
            operator_id: "op_2",
            tenant_id: "tnt_demo",
            email: "viewer@lupid.local",
            full_name: "Demo Viewer",
            role: "viewer",
            is_active: true,
            created_at: NOW_ISO,
            updated_at: NOW_ISO,
          },
        ],
        total: 2,
      }),
    }),
  )

  // HITL + alerts default mocks in `mockApi` already return empty lists,
  // which the sparkline query handles gracefully (flat baseline).
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("tenant landing preserves data-testid='tenant-overview'", async ({
  page,
}) => {
  await stubTenantRoutes(page)
  await page.goto("/tenant")
  await expect(page.getByTestId("tenant-overview")).toBeVisible({
    timeout: 15_000,
  })
})

test("TenantStatStrip renders three stat tiles", async ({ page }) => {
  await stubTenantRoutes(page)
  await page.goto("/tenant")
  await expect(page.getByTestId("stat-card-tenant-stat-workspaces")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("stat-card-tenant-stat-projects")).toBeVisible()
  await expect(page.getByTestId("stat-card-tenant-stat-members")).toBeVisible()
})

test("OperatorsTable renders one row per operator", async ({ page }) => {
  await stubTenantRoutes(page)
  await page.goto("/tenant")
  await expect(
    page.getByTestId("dashboard-card-operators-table"),
  ).toBeVisible({ timeout: 15_000 })
  const rows = page.getByTestId("operator-row")
  await expect(rows).toHaveCount(2)
})

test("WorkspacesGridCard renders one card per workspace with sparkline SVGs", async ({
  page,
}) => {
  await stubTenantRoutes(page)
  await page.goto("/tenant")
  await expect(
    page.getByTestId("dashboard-card-workspaces-grid"),
  ).toBeVisible({ timeout: 15_000 })
  const cards = page.getByTestId("workspace-grid-card")
  await expect(cards).toHaveCount(2)
  // Each card carries an alerts sparkline + a hitl sparkline; both are
  // SVG-driven (not Recharts) so the assertion targets the testid + svg.
  await expect(
    cards.first().getByTestId("workspace-grid-card-alerts-sparkline").locator("svg"),
  ).toBeVisible({ timeout: 15_000 })
  await expect(
    cards.first().getByTestId("workspace-grid-card-hitl-sparkline").locator("svg"),
  ).toBeVisible()
})
