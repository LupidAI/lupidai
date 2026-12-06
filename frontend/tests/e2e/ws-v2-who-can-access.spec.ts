/**
 * WS-V2-16 — "Who can access this?" panels (WS-V2-14).
 *
 * Two read-only pages backed by the WS-V2-05 effective-access endpoints:
 *   - workspace: `GET /workspaces/{ws}/access`            → `workspace-access-page`
 *   - project:   `GET /workspaces/{ws}/projects/{p}/access` → `project-access-page`
 *
 * Each renders the shared `<AccessTable/>` (`access-table`) with one
 * `access-row` per grant and a provenance badge: `source-direct`,
 * `source-group` (carries a link to the group), or `source-cascade`. A
 * text filter (`access-filter`) narrows the list.
 *
 * Mock-based: stubs the access endpoints with a direct + group + cascade mix.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"
import type { AccessRow } from "../../lib/types"

const WS = "33333333-3333-3333-3333-333333333333"
const NOW = "2026-05-20T00:00:00Z"

const ROWS: AccessRow[] = [
  { email: "alice@acme.test", role: "WorkspaceOwner", source: "direct", granted_at: NOW },
  {
    email: "bob@acme.test",
    role: "WorkspaceEditor",
    source: "group",
    group_id: "grp_eng",
    group_name: "Engineering",
    granted_at: NOW,
  },
  { email: "carol@acme.test", role: "WorkspaceViewer", source: "cascade", granted_at: NOW },
]

async function stubWorkspaceForLayout(page: import("@playwright/test").Page) {
  await page.route(`**/api/v1/workspaces/${WS}`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: WS,
        name: "Acme",
        slug: "acme",
        cascade_tenant_admins: false,
        project_count: 1,
        member_count: 3,
        my_role: "WorkspaceOwner",
      }),
    }),
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("workspace access — renders direct / group / cascade source badges", async ({
  page,
}) => {
  await stubWorkspaceForLayout(page)
  await page.route(`**/api/v1/workspaces/${WS}/access`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ rows: ROWS }),
    }),
  )
  await page.goto(`/workspaces/${WS}/access`)
  await expect(page.getByTestId("workspace-access-page")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-table")).toBeVisible()
  await expect(page.getByTestId("access-row")).toHaveCount(3)
  await expect(page.getByTestId("source-direct")).toBeVisible()
  await expect(page.getByTestId("source-group")).toBeVisible()
  await expect(page.getByTestId("source-cascade")).toBeVisible()
  // The group badge links to the group detail page.
  await expect(
    page.getByTestId("source-group").getByRole("link", { name: "Engineering" }),
  ).toHaveAttribute("href", "/tenant/groups/grp_eng")
})

test("workspace access — text filter narrows the table", async ({ page }) => {
  await stubWorkspaceForLayout(page)
  await page.route(`**/api/v1/workspaces/${WS}/access`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ rows: ROWS }),
    }),
  )
  await page.goto(`/workspaces/${WS}/access`)
  await expect(page.getByTestId("access-table")).toBeVisible({ timeout: 15_000 })
  await page.getByTestId("access-filter").fill("alice")
  await expect(page.getByTestId("access-row")).toHaveCount(1)
  await expect(page.getByTestId("access-table")).toContainText("alice@acme.test")
})

test("project access — renders the 3-arm cascade", async ({ page }) => {
  // The project access page mounts under the project layout — stub the shell.
  await mockProjectShell(page)
  await page.route(
    "**/api/v1/workspaces/ws_acme/projects/prj_chatbot/access",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          workspace_id: "ws_acme",
          rows: [
            { email: "dan@acme.test", role: "ProjectAdmin", source: "direct", granted_at: NOW },
            {
              email: "erin@acme.test",
              role: "ProjectViewer",
              source: "group",
              group_id: "grp_sec",
              group_name: "Security",
              granted_at: NOW,
            },
            { email: "frank@acme.test", role: "ProjectViewer", source: "cascade", granted_at: NOW },
          ] satisfies AccessRow[],
        }),
      }),
  )
  await page.goto(projectUrl("/access"))
  await expect(page.getByTestId("project-access-page")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-row")).toHaveCount(3)
  await expect(page.getByTestId("source-direct")).toBeVisible()
  await expect(page.getByTestId("source-group")).toBeVisible()
  await expect(page.getByTestId("source-cascade")).toBeVisible()
})

test("project access — empty state when no grants", async ({ page }) => {
  await mockProjectShell(page)
  await page.route(
    "**/api/v1/workspaces/ws_acme/projects/prj_chatbot/access",
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ workspace_id: "ws_acme", rows: [] }),
      }),
  )
  await page.goto(projectUrl("/access"))
  await expect(page.getByTestId("project-access-page")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("access-row")).toHaveCount(0)
  await expect(page.getByText(/No one has access yet/i)).toBeVisible()
})
