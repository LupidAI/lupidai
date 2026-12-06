import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

/**
 * WS-28 — Member admin Playwright smokes.
 *
 * Covers:
 *   - Workspace members page (live WS-07 backend; mocked here).
 *   - Project members page (WS-08 stubs).
 *   - Group detail tabs — Members / Grants / Settings (WS-09 stubs).
 *   - GrantRoleDialog excludes tenant-plane roles.
 *
 * The previous fixer left `lib/api.ts` calling the workspace/project
 * backend at `/api/v1/workspaces/...`, so all the routes below stub the
 * `/api/v1/*` BFF path. Group routes live at `/api/v1/groups/...`.
 */

const WS_ID = "ws_acme"
const NOW = "2026-05-20T00:00:00Z"

const ADMIN_EMAIL = "admin@agentum.local"
const OTHER_EMAIL = "alice@example.com"

interface WorkspaceMemberFixture {
  operator_email: string
  role: string
  granted_at: string
  grant_id?: string
}

const BASE_MEMBERS: WorkspaceMemberFixture[] = [
  {
    grant_id: "gr_admin",
    operator_email: ADMIN_EMAIL,
    role: "WorkspaceOwner",
    granted_at: NOW,
  },
  {
    grant_id: "gr_alice",
    operator_email: OTHER_EMAIL,
    role: "WorkspaceEditor",
    granted_at: NOW,
  },
]

const FIXTURE_WORKSPACE = {
  workspace_id: WS_ID,
  name: "Acme",
  slug: "acme",
  description: "Customer-facing copilots",
  cascade_tenant_admins: true,
  project_count: 1,
  member_count: 2,
  my_role: "WorkspaceOwner",
  status: "healthy",
  created_by_email: ADMIN_EMAIL,
  tenant_id: "tnt_demo",
  template_id: null,
  created_at: NOW,
  updated_at: NOW,
  deleted_at: null,
  delete_purge_after: null,
}

async function stubWorkspaceMembers(
  page: Page,
  opts: {
    members?: WorkspaceMemberFixture[]
    groups?: Array<{ group_id: string; role: string }>
    // If set, DELETE responds with that status + body.
    deleteError?: { status: number; body: Record<string, unknown> }
  } = {},
) {
  const state = {
    members: [...(opts.members ?? BASE_MEMBERS)],
  }

  await page.route(`**/api/v1/workspaces/${WS_ID}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(FIXTURE_WORKSPACE),
    })
  })

  await page.route(
    `**/api/v1/workspaces/${WS_ID}/members**`,
    (route) => {
      const url = new URL(route.request().url())
      const method = route.request().method()
      // single-member endpoints carry an email segment after /members/
      const memberMatch = url.pathname.match(
        new RegExp(
          `/api/v1/workspaces/${WS_ID}/members/([^/]+)$`,
        ),
      )
      if (memberMatch) {
        const email = decodeURIComponent(memberMatch[1])
        if (method === "PATCH") {
          const body = JSON.parse(route.request().postData() ?? "{}") as {
            role?: string
          }
          const idx = state.members.findIndex(
            (m) => m.operator_email === email,
          )
          if (idx >= 0 && body.role) {
            state.members[idx] = { ...state.members[idx], role: body.role }
            route.fulfill({
              status: 200,
              contentType: "application/json",
              body: JSON.stringify(state.members[idx]),
            })
            return
          }
        }
        if (method === "DELETE") {
          if (opts.deleteError) {
            route.fulfill({
              status: opts.deleteError.status,
              contentType: "application/json",
              body: JSON.stringify(opts.deleteError.body),
            })
            return
          }
          state.members = state.members.filter(
            (m) => m.operator_email !== email,
          )
          route.fulfill({ status: 204, body: "" })
          return
        }
      }

      // Collection endpoint — list or invite.
      if (method === "POST") {
        const body = JSON.parse(route.request().postData() ?? "{}") as {
          operator_email?: string
          role?: string
        }
        if (body.operator_email && body.role) {
          const row: WorkspaceMemberFixture = {
            grant_id: `gr_${Math.random().toString(36).slice(2, 8)}`,
            operator_email: body.operator_email,
            role: body.role,
            granted_at: NOW,
          }
          state.members.push(row)
          route.fulfill({
            status: 201,
            contentType: "application/json",
            body: JSON.stringify(row),
          })
          return
        }
      }
      // Default GET list.
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          members: state.members,
          ...(opts.groups ? { groups: opts.groups } : {}),
        }),
      })
    },
  )
}

test.describe("WS-28 member admin", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
  })

  test("workspace members list renders direct rows", async ({ page }) => {
    await stubWorkspaceMembers(page)
    await page.goto(`/workspaces/${WS_ID}/members`)
    await page.waitForLoadState("networkidle")

    await expect(page.getByTestId("member-admin-table")).toBeVisible()
    await expect(
      page.getByTestId(`member-row-${ADMIN_EMAIL}`),
    ).toBeVisible()
    await expect(
      page.getByTestId(`member-row-${OTHER_EMAIL}`),
    ).toBeVisible()
    // 5 — only direct rows because data.groups is empty.
    await expect(page.getByTestId("member-admin-heading")).toContainText(
      "Members (2)",
    )
  })

  test("invite happy path posts + shows toast.success", async ({ page }) => {
    await stubWorkspaceMembers(page)
    await page.goto(`/workspaces/${WS_ID}/members`)
    await page.waitForLoadState("networkidle")

    // Open dialog
    await page.getByTestId("member-admin-invite-button").click()
    await expect(page.getByTestId("invite-member-dialog")).toBeVisible()

    // Submit the form. The POST is intercepted by stubWorkspaceMembers.
    const newEmail = "bob@example.com"
    await page.getByTestId("invite-member-email").fill(newEmail)
    const [request] = await Promise.all([
      page.waitForRequest(
        (req) =>
          req.url().endsWith(`/api/v1/workspaces/${WS_ID}/members`) &&
          req.method() === "POST",
      ),
      page.getByTestId("invite-member-submit").click(),
    ])
    const body = JSON.parse(request.postData() ?? "{}") as {
      operator_email?: string
      role?: string
    }
    expect(body.operator_email).toBe(newEmail)
    expect(body.role).toBe("WorkspaceOwner")

    // Toast appears (sonner renders into a region with role="status").
    await expect(page.getByText("Member invited")).toBeVisible()
    // New row eventually appears after invalidate + refetch.
    await expect(page.getByTestId(`member-row-${newEmail}`)).toBeVisible()
  })

  test("last-owner removal surfaces friendly toast", async ({ page }) => {
    await stubWorkspaceMembers(page, {
      deleteError: {
        status: 409,
        body: {
          error: "last_owner",
          message: "Cannot remove the last owner",
        },
      },
    })
    await page.goto(`/workspaces/${WS_ID}/members`)
    await page.waitForLoadState("networkidle")

    await page.getByTestId(`member-remove-${ADMIN_EMAIL}`).click()
    await expect(page.getByTestId("confirm-remove-dialog")).toBeVisible()
    await page.getByTestId("confirm-remove-confirm").click()

    await expect(
      page.getByText(
        /Cannot remove the last owner\. Make another member an owner first\./,
      ),
    ).toBeVisible()
  })

  test("caller-removes-self confirm copy", async ({ page }) => {
    await stubWorkspaceMembers(page)
    await page.goto(`/workspaces/${WS_ID}/members`)
    await page.waitForLoadState("networkidle")

    await page.getByTestId(`member-remove-${ADMIN_EMAIL}`).click()
    await expect(page.getByTestId("confirm-remove-dialog")).toBeVisible()
    await expect(
      page.getByText(/You are about to remove YOURSELF\. You may lose access/),
    ).toBeVisible()
  })

  test("group-source rows are read-only (v1 has none — empty assertion)", async ({
    page,
  }) => {
    // Until WS-09 ships, `groups` is empty and every rendered row is
    // `source: "direct"`. We assert that NO group-inherited badge is
    // rendered (no element with text starting "via "). When WS-09 lands,
    // this test gains a positive-case branch — for now the negative case
    // is the contract.
    await stubWorkspaceMembers(page)
    await page.goto(`/workspaces/${WS_ID}/members`)
    await page.waitForLoadState("networkidle")
    await expect(page.locator("text=/^via /")).toHaveCount(0)
    // Every rendered row has the "direct" badge.
    const directBadges = page.locator(
      "[data-testid^='member-row-'] >> text=direct",
    )
    await expect(directBadges).toHaveCount(2)
  })

  test("project members page renders via stubs", async ({ page }) => {
    await mockProjectShell(page)
    // The new project-members route ships with USE_STUBS-gated calls so
    // the in-process stubs handle list/invite/etc. No further route.
    await page.goto(projectUrl("/members"))
    await page.waitForLoadState("networkidle")
    await expect(page.getByTestId("member-admin-table")).toBeVisible()
    await expect(
      page.getByTestId("member-admin-invite-button"),
    ).toBeVisible()
  })

  test("group detail tabs render", async ({ page }) => {
    await page.goto("/tenant/groups/grp_customer_success")
    await page.waitForLoadState("networkidle")
    await expect(page.getByTestId("group-detail-page")).toBeVisible()
    await expect(page.getByTestId("group-tab-members")).toBeVisible()
    await expect(page.getByTestId("group-tab-grants")).toBeVisible()
    await expect(page.getByTestId("group-tab-settings")).toBeVisible()
    await expect(page.getByTestId("group-members-tab")).toBeVisible()
  })

  test("group grants tab shows scope_name (not raw UUID)", async ({ page }) => {
    await page.goto("/tenant/groups/grp_customer_success")
    await page.waitForLoadState("networkidle")
    await page.getByTestId("group-tab-grants").click()
    await expect(page.getByTestId("group-grants-tab")).toBeVisible()
    // The seeded grant scopes "ws_acme" → resolved as "Acme" via stub
    // resolveScopeName. Assert we render the resolved name, not the raw
    // ID.
    const scope = page.getByTestId("group-grant-scope-gnt_cs_viewer")
    await expect(scope).toHaveText(/Acme/)
    await expect(scope).not.toHaveText(/^ws_acme$/)
  })

  test("GrantRoleDialog excludes TenantSuperAdmin", async ({ page }) => {
    await page.goto("/tenant/groups/grp_customer_success")
    await page.waitForLoadState("networkidle")
    await page.getByTestId("group-tab-grants").click()
    await page.getByTestId("group-grants-create-button").click()
    await expect(page.getByTestId("grant-role-dialog")).toBeVisible()

    // Open the role dropdown.
    await page.getByTestId("grant-role-role").click()
    // Each role option becomes a listbox item — assert tenant-plane
    // roles are absent regardless of scope kind.
    await expect(page.getByRole("option", { name: "WorkspaceOwner" })).toBeVisible()
    await expect(
      page.getByRole("option", { name: "TenantSuperAdmin" }),
    ).toHaveCount(0)
    await expect(
      page.getByRole("option", { name: "TenantAuditor" }),
    ).toHaveCount(0)
  })

  test("data-testid present on every interactive element", async ({ page }) => {
    await stubWorkspaceMembers(page)
    await page.goto(`/workspaces/${WS_ID}/members`)
    await page.waitForLoadState("networkidle")

    // Heading + table + invite button + row + remove button.
    await expect(page.getByTestId("member-admin-heading")).toBeVisible()
    await expect(page.getByTestId("member-admin-table")).toBeVisible()
    await expect(page.getByTestId("member-admin-invite-button")).toBeVisible()
    await expect(
      page.getByTestId(`member-row-${ADMIN_EMAIL}`),
    ).toBeVisible()
    await expect(
      page.getByTestId(`member-remove-${ADMIN_EMAIL}`),
    ).toBeVisible()
    // Open the invite dialog and assert its testids too.
    await page.getByTestId("member-admin-invite-button").click()
    await expect(page.getByTestId("invite-member-dialog")).toBeVisible()
    await expect(page.getByTestId("invite-member-email")).toBeVisible()
    await expect(page.getByTestId("invite-member-role")).toBeVisible()
    await expect(page.getByTestId("invite-member-cancel")).toBeVisible()
    await expect(page.getByTestId("invite-member-submit")).toBeVisible()
  })
})
