/**
 * WS-V2-09d-phase-c — "Who can access this?" breakdown assertions.
 *
 * At /workspaces/{ws}/members, asserts the per-source breakdown (now the
 * Source filter: direct / group / inherited) renders and, when cascade is
 * on, the cascade explanation next to the Source header.
 *
 * Repeats the same assertions at the project scope.
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
} from "./helpers/api-mock"

const STUB_WS = "ws_acme"
const STUB_PROJECT = "prj_chatbot"
const STUB_TENANT = "tnt_demo"
const NOW_ISO = "2026-05-20T00:00:00Z"

function stubWorkspace(page: Page, cascadeOn: boolean) {
  return page.route(`**/api/v1/workspaces/${STUB_WS}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: STUB_WS,
        name: "Acme",
        slug: "acme",
        description: "",
        cascade_tenant_admins: cascadeOn,
        project_count: 1,
        member_count: 3,
        my_role: "WorkspaceOwner",
        status: "healthy",
        tenant_id: STUB_TENANT,
        created_at: NOW_ISO,
        updated_at: NOW_ISO,
      }),
    })
  })
}

const SAMPLE_ROWS = [
  {
    email: "alice@example.com",
    role: "WorkspaceAdmin",
    source: "direct",
    granted_at: NOW_ISO,
  },
  {
    email: "bob@example.com",
    role: "WorkspaceEditor",
    source: "group",
    group_id: "grp_eng",
    group_name: "Engineering",
    granted_at: NOW_ISO,
  },
  {
    email: "carol@example.com",
    role: "WorkspaceViewer",
    source: "cascade",
    granted_at: NOW_ISO,
  },
]

async function stubMembersAndAccess(page: Page) {
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/members**`,
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ members: [], groups: [] }),
      }),
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/access**`,
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ rows: SAMPLE_ROWS }),
      }),
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/members**`,
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ members: [], groups: [] }),
      }),
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/access**`,
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          workspace_id: STUB_WS,
          rows: SAMPLE_ROWS,
        }),
      }),
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

// UX-52: the "Who can access this?" sidebar card became the Source filter
// above the members table (same test-ids: `who-can-access` and its
// `-direct|-group|-cascade` segments). The "Cascade is on" sub-card is gone —
// the cascade is explained once, by the (i) next to the Source header
// (`cascade-note`).

test("Source filter renders all three sources on workspace members", async ({
  page,
}) => {
  await stubWorkspace(page, true)
  await stubMembersAndAccess(page)

  await page.goto(`/workspaces/${STUB_WS}/members`)
  await expect(page.getByTestId("who-can-access")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("who-can-access-direct")).toBeVisible()
  await expect(page.getByTestId("who-can-access-group")).toBeVisible()
  await expect(page.getByTestId("who-can-access-cascade")).toBeVisible()
  // Tenant-cascade rows join the table as inherited rows.
  await expect(page.getByTestId("member-row-carol@example.com")).toHaveAttribute(
    "data-source",
    "inherited",
  )
})

test("cascade explanation shows in the Source header when cascade is on", async ({
  page,
}) => {
  await stubWorkspace(page, true)
  await stubMembersAndAccess(page)

  await page.goto(`/workspaces/${STUB_WS}/members`)
  await expect(page.getByTestId("cascade-note")).toBeVisible({ timeout: 15_000 })
  await expect(
    page.getByTestId("dashboard-card-who-can-access-cascade-card"),
  ).toHaveCount(0)
})

test("cascade explanation is absent when cascade is off", async ({ page }) => {
  await stubWorkspace(page, false)
  await stubMembersAndAccess(page)

  await page.goto(`/workspaces/${STUB_WS}/members`)
  await expect(page.getByTestId("who-can-access")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("cascade-note")).toHaveCount(0)
})

test("Source filter renders on project members with all three sources", async ({
  page,
}) => {
  await mockProjectShell(page)
  await stubMembersAndAccess(page)

  await page.goto(
    `/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/members`,
  )
  await expect(page.getByTestId("who-can-access")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("who-can-access-direct")).toBeVisible()
  await expect(page.getByTestId("who-can-access-group")).toBeVisible()
  await expect(page.getByTestId("who-can-access-cascade")).toBeVisible()
})
