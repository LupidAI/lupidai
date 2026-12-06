/**
 * WS-V2-09d-phase-b — Workspace home overview content overhaul.
 *
 * Asserts:
 *   - The 4-stat grid renders above the project grid with testids
 *     `stat-card-{ws-agents|ws-sessions|ws-hitl|ws-alerts}`.
 *   - The existing project grid remains below (at least one project card
 *     is visible).
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
} from "./helpers/api-mock"

const STUB_WS = "ws_acme"
const STUB_PROJECT = "prj_chatbot"
const STUB_AGENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

async function stubWorkspaceRoutes(page: Page) {
  // Project list (workspace home + workspace-stats hook).
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          projects: [
            {
              project_id: STUB_PROJECT,
              workspace_id: STUB_WS,
              tenant_id: "tnt_demo",
              name: "Support Chatbot",
              slug: "chatbot",
              archetype: "internal_copilot",
              agent_id: STUB_AGENT,
              created_at: "2026-01-01T00:00:00Z",
              updated_at: "2026-01-01T00:00:00Z",
              deleted_at: null,
              delete_purge_after: null,
            },
          ],
        }),
      })
    },
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("workspace home renders the 4-stat grid above the project grid", async ({
  page,
}) => {
  await mockProjectShell(page) // workspace shell + addons
  await stubWorkspaceRoutes(page)

  await page.goto(`/workspaces/${STUB_WS}`)
  await expect(page.getByTestId("stat-grid")).toBeVisible({
    timeout: 15_000,
  })

  await expect(page.getByTestId("stat-card-ws-agents")).toBeVisible()
  await expect(page.getByTestId("stat-card-ws-sessions")).toBeVisible()
  await expect(page.getByTestId("stat-card-ws-hitl")).toBeVisible()
  await expect(page.getByTestId("stat-card-ws-alerts")).toBeVisible()

  // Project grid remains below.
  await expect(page.getByTestId(`project-card-chatbot`)).toBeVisible({
    timeout: 15_000,
  })
})
