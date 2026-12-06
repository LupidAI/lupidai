/**
 * WS-V2-09d-phase-c — `<CascadeNote>` consumer assertions.
 *
 * Verifies the cascade explanation renders at the 3 known consumer
 * sites (UX-52: on the members pages it is the (i) popover next to the
 * table's Source header; on workspace settings it is the banner):
 *   - workspace settings page (always — tone reflects current toggle)
 *   - workspace members page  (only when cascade is on)
 *   - project members page    (always)
 *
 * Each assertion anchors on the shared `data-testid="cascade-note"`
 * so any future consumer is automatically covered by adding a new
 * route stub here.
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
        description: "Customer-facing copilots",
        cascade_tenant_admins: cascadeOn,
        project_count: 3,
        member_count: 7,
        my_role: "WorkspaceOwner",
        status: "healthy",
        tenant_id: STUB_TENANT,
        created_at: NOW_ISO,
        updated_at: NOW_ISO,
      }),
    })
  })
}

async function stubMembersAndAccess(page: Page) {
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/members**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ members: [], groups: [] }),
      })
    },
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/access**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ rows: [] }),
      })
    },
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/members**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ members: [], groups: [] }),
      })
    },
  )
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/access**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ workspace_id: STUB_WS, rows: [] }),
      })
    },
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("CascadeNote renders on workspace settings", async ({ page }) => {
  await stubWorkspace(page, true)
  await page.goto(`/workspaces/${STUB_WS}/settings`)
  await expect(page.getByTestId("workspace-settings")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("cascade-note")).toBeVisible()
})

test("CascadeNote renders on workspace members when cascade is on", async ({
  page,
}) => {
  await stubWorkspace(page, true)
  await stubMembersAndAccess(page)
  await page.goto(`/workspaces/${STUB_WS}/members`)
  await expect(page.getByTestId("cascade-note")).toBeVisible({
    timeout: 15_000,
  })
})

test("CascadeNote is absent on workspace members when cascade is off", async ({
  page,
}) => {
  await stubWorkspace(page, false)
  await stubMembersAndAccess(page)
  await page.goto(`/workspaces/${STUB_WS}/members`)
  await expect(page.getByTestId("member-admin-table")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("cascade-note")).toHaveCount(0)
})

test("CascadeNote always renders on project members", async ({ page }) => {
  await mockProjectShell(page)
  await stubMembersAndAccess(page)
  await page.goto(
    `/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/members`,
  )
  await expect(page.getByTestId("cascade-note")).toBeVisible({
    timeout: 15_000,
  })
})
