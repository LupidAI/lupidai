/**
 * WS-V2-09b — Tenant section smoke tests.
 *
 * Covers the `/tenant/*` route shell after the WS-V2-09b nav rework:
 *   - Tenant scope has NO additional nav chrome beyond the global LupiShell
 *     (the WS-V2-10 `<TenantTabStrip/>` was deleted as a duplicate of
 *     LupiShell's flyouts).
 *   - LupiShell is present at every scope.
 *   - Tenant pages render directly under LupiShell's content area.
 *   - ForbiddenPage-equivalents stay reachable from tenant routes.
 *
 * Server-side auth: `app/(dashboard)/tenant/layout.tsx` still calls
 * `await auth()` server-side (NextAuth v5) which reads the real session
 * cookie from `storageState`. `mockAuthAs*` only swaps the client
 * `/api/auth/session` response that `useSession()` reads — that's enough
 * for client ActionGate evaluation.
 */
import { test, expect } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockAuthAsSuperAdmin,
} from "./helpers/api-mock"

const TENANT_ID = "00000000-0000-0000-0000-000000000001"

const FIXTURE_WORKSPACES = [
  {
    workspace_id: "ws_acme",
    name: "Acme",
    slug: "acme",
    cascade_tenant_admins: true,
    project_count: 3,
    member_count: 5,
    status: "healthy" as const,
    created_at: "2026-05-20T00:00:00Z",
    tenant_id: TENANT_ID,
  },
  {
    workspace_id: "ws_atlas",
    name: "Atlas",
    slug: "atlas",
    cascade_tenant_admins: false,
    project_count: 0,
    member_count: 2,
    status: "orphaned" as const,
    created_at: "2026-05-20T00:00:00Z",
    tenant_id: TENANT_ID,
  },
]

async function stubWorkspaceRoutes(page: import("@playwright/test").Page) {
  await page.route("**/api/v1/workspaces**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ workspaces: FIXTURE_WORKSPACES }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await stubWorkspaceRoutes(page)
})

test("tenant layout — LupiShell mounts, no tenant-scope top-bar", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto("/tenant")
  await expect(page.getByTestId("tenant-layout")).toBeVisible()
  // LupiShell is the only nav chrome at tenant scope.
  await expect(page.getByTestId("lupi-shell")).toBeVisible()
  // No DockableTopBar (workspace/project scope only) and no legacy
  // tab-strip / top-nav.
  await expect(page.getByTestId("workspace-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("tenant-tab-overview")).toHaveCount(0)
  await expect(page.getByTestId("top-nav")).toHaveCount(0)
})

test("tenant workspaces — admin table renders with status badges and owner fallback", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto("/tenant/workspaces")
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Workspaces")
  await expect(page.getByTestId("tenant-workspaces-table")).toBeVisible()
  await expect(page.getByTestId("tenant-workspace-row-acme")).toBeVisible()
  await expect(page.getByTestId("tenant-workspace-row-atlas")).toBeVisible()
  // created_by_email omitted → "—" fallback
  await expect(page.getByTestId("tenant-workspace-row-acme")).toContainText("—")
  // status badges render
  await expect(page.getByTestId("workspace-status-healthy").first()).toBeVisible()
  await expect(page.getByTestId("workspace-status-orphaned").first()).toBeVisible()
})

test("tenant groups — list page renders (WS-28 replaced the WS-27 stub)", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.route("**/api/v1/tenant/groups", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ groups: [] }),
    })
  })
  await page.goto("/tenant/groups")
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("groups-list-page")).toBeVisible()
  await expect(page.locator("h1")).toContainText("Groups")
  await expect(page.getByTestId("groups-list-empty")).toBeVisible()
})

test("tenant audit — hidden for non-superadmin (ActionGate fallback=hide)", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await page.goto("/tenant/audit")
  // LupiShell is the session-readiness signal now that there is no tab-strip.
  await expect(page.getByTestId("lupi-shell")).toBeVisible({
    timeout: 15_000,
  })
  // The audit page body is gated away.
  await expect(page.getByTestId("tenant-audit-page")).toHaveCount(0)
})

test("tenant billing — placeholder copy renders", async ({ page }) => {
  await mockAuthAsAdmin(page)
  await page.goto("/tenant/billing")
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("billing-501-placeholder")).toBeVisible()
  await expect(page.getByText(/v1\.5/)).toBeVisible()
})

test("tenant audit — superadmin can reach the page", async ({ page }) => {
  await mockAuthAsSuperAdmin(page)
  await page.goto("/tenant/audit")
  await expect(page.getByTestId("lupi-shell")).toBeVisible({ timeout: 15_000 })
  // Page renders for superadmin (TenantAuditReadCrossWorkspace allowed).
  await expect(page.getByTestId("tenant-audit-page")).toBeVisible({
    timeout: 15_000,
  })
})
