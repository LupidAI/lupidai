/**
 * WS-V2-16 — Access-changes audit view (WS-V2-15).
 *
 * The change-only tenant audit feed at `/tenant/audit/changes`, backed by
 * `GET /tenant/audit/changes`. Gated by the same
 * `TenantAuditReadCrossWorkspace` action as the parent audit page, so it
 * renders for superadmin and is hidden for admin.
 *
 * Testids: `access-changes-page`, `access-changes-table`,
 * `access-changes-row`, `access-changes-export-csv`,
 * `access-changes-filter-{workspace-id,project-id,from,to}`.
 *
 * Mock-based: stubs the changes endpoint with a couple of access-change rows.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockAuthAsSuperAdmin,
} from "./helpers/api-mock"

const TENANT_ID = "00000000-0000-0000-0000-000000000001"

const CHANGE_EVENTS = [
  {
    event_id: "chg-1",
    event_type: "config_change",
    ts: "2026-05-20T10:00:00Z",
    tenant_id: TENANT_ID,
    agent_id: null,
    session_id: null,
    actor: "owner@acme.test",
    tool: "workspace.member.role_assign",
    resource: "",
    outcome: "allow",
    risk_score: 0,
    detail: { target_email: "bob@acme.test", role: "WorkspaceEditor" },
    workspace_id: "ws_acme",
    project_id: null,
  },
  {
    event_id: "chg-2",
    event_type: "config_change",
    ts: "2026-05-20T11:00:00Z",
    tenant_id: TENANT_ID,
    agent_id: null,
    session_id: null,
    actor: "admin@acme.test",
    tool: "project.create",
    resource: "",
    outcome: "allow",
    risk_score: 0,
    detail: {},
    workspace_id: "ws_acme",
    project_id: "prj_chatbot",
  },
]

async function stubChanges(
  page: import("@playwright/test").Page,
  events = CHANGE_EVENTS,
) {
  await page.route("**/api/v1/tenant/audit/changes**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        events,
        total: events.length,
        page_count: 1,
        limit: 100,
        offset: 0,
      }),
    }),
  )
  // Each change row's Scope badge lazily resolves the workspace/project NAME
  // via `useWorkspaceProjectNames` (one `api.workspaces.get` /
  // `api.projects.get` per unique id). Those single-resource lookups are NOT
  // covered by mockApi's generic list stub; without a stub they hit the
  // (absent) backend and the `AccessDeniedBoundary` swallows the page.
  await page.route("**/api/v1/workspaces/ws_acme", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: "ws_acme",
        name: "Acme",
        slug: "acme",
        cascade_tenant_admins: false,
        project_count: 1,
        member_count: 1,
        my_role: "WorkspaceOwner",
      }),
    }),
  )
  await page.route(
    "**/api/v1/workspaces/ws_acme/projects/prj_chatbot",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          project_id: "prj_chatbot",
          workspace_id: "ws_acme",
          tenant_id: TENANT_ID,
          name: "Support Chatbot",
          slug: "chatbot",
          archetype: "internal_copilot",
          agent_id: null,
          created_at: "2026-05-20T00:00:00Z",
          updated_at: "2026-05-20T00:00:00Z",
        }),
      }),
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
})

test("access changes — superadmin sees the page, table, and CSV button", async ({
  page,
}) => {
  await mockAuthAsSuperAdmin(page)
  await stubChanges(page)
  await page.goto("/tenant/audit/changes")
  // The tenant tab strip renders once the session resolves; use it as the
  // session-readiness signal so the inner page's <ActionGate> has resolved
  // out of its loading placeholder before we assert the gated content.
  // WS-V2-09b: tenant-tab-strip is gone; LupiShell is the new readiness signal.
  await expect(page.getByTestId("lupi-shell")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-changes-page")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-changes-table")).toBeVisible()
  await expect(page.getByTestId("access-changes-row")).toHaveCount(2)
  // The CSV export button is present and enabled (events present).
  const csv = page.getByTestId("access-changes-export-csv")
  await expect(csv).toBeVisible()
  await expect(csv).toBeEnabled()
  // The change rows surface the actor + action.
  await expect(page.getByTestId("access-changes-table")).toContainText(
    "workspace.member.role_assign",
  )
})

test("access changes — filter bar exposes scope + window fields", async ({
  page,
}) => {
  await mockAuthAsSuperAdmin(page)
  await stubChanges(page)
  await page.goto("/tenant/audit/changes")
  // WS-V2-09b: tenant-tab-strip is gone; LupiShell is the new readiness signal.
  await expect(page.getByTestId("lupi-shell")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-changes-filter-bar")).toBeVisible({
    timeout: 15_000,
  })
  for (const f of ["workspace-id", "project-id", "from", "to"]) {
    await expect(page.getByTestId(`access-changes-filter-${f}`)).toBeVisible()
  }
})

test("access changes — CSV button disabled when there are no changes", async ({
  page,
}) => {
  await mockAuthAsSuperAdmin(page)
  await stubChanges(page, [])
  await page.goto("/tenant/audit/changes")
  await expect(page.getByTestId("access-changes-page")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-changes-row")).toHaveCount(0)
  await expect(page.getByTestId("access-changes-export-csv")).toBeDisabled()
})

test("access changes — hidden for admin (ActionGate fallback=hide)", async ({
  page,
}) => {
  await mockAuthAsAdmin(page)
  await stubChanges(page)
  await page.goto("/tenant/audit/changes")
  // The tenant tab strip always mounts — use it as the readiness signal
  // instead of `networkidle` (the dashboard polls/SSEs and never settles).
  // WS-V2-09b: tenant-tab-strip is gone; LupiShell is the new readiness signal.
  await expect(page.getByTestId("lupi-shell")).toBeVisible({
    timeout: 15_000,
  })
  // admin lacks TenantAuditReadCrossWorkspace → the page body is gated away.
  await expect(page.getByTestId("access-changes-page")).toHaveCount(0)
})
