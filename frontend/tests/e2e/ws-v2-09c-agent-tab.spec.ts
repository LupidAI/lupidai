/**
 * WS-V2-09c-phase-b + UX overhaul W5-T1 — the project Agent page.
 *
 * Regression guard for:
 *   - The sidebar "Agent" entry (`project-tab-agent`, kept from the pre-W2
 *     tab strip) navigates to the project-nested `/agent` path (NOT the
 *     deleted `/agents/[id]` route) and is marked current there.
 *   - The page has four tabs (Overview · Capabilities · Credentials ·
 *     Identity schema); Users / Sessions (raw) / Audit / Reach are gone.
 *   - Old `?tab=` links redirect: audit/users/sessions → the project page
 *     filtered to the agent; reach → Overview `#locations`.
 *   - KPI tiles lead the Overview, and lifecycle actions (suspend,
 *     quarantine, emergency kill) only exist inside the "Actions" menu.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const AGENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("agent entry — visible in the project sidebar", async ({ page }) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  const entry = page.getByTestId("project-tab-agent")
  await expect(entry).toBeVisible({ timeout: 15_000 })
  await expect(entry).toContainText("Agent")
})

test("agent entry — clicking navigates to /agent (NOT the deleted /agents/[id] route)", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/"))
  await page.getByTestId("project-tab-agent").click()
  await expect(page).toHaveURL(/\/workspaces\/[^/]+\/projects\/[^/]+\/agent$/)
})

test("agent page — four tabs, KPIs first, stays inside the project layout", async ({ page }) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/agent"))

  // Sidebar marks the Agent entry current.
  await expect(page.getByTestId("project-tab-agent")).toHaveAttribute("aria-current", "page", {
    timeout: 15_000,
  })

  const tabs = page.getByTestId("agent-tabs").getByRole("tab")
  await expect(tabs).toHaveText(["Overview", "Capabilities", "Credentials", "Identity schema"])

  await expect(page.getByTestId("agent-kpis")).toBeVisible()
  await expect(page.getByTestId("agent-tools-mcp")).toBeVisible()
  await expect(page.getByTestId("agent-link-activity")).toHaveAttribute(
    "href",
    new RegExp(`/audit\\?agent=${AGENT_ID}$`),
  )
})

test("agent page — destructive actions live only in the Actions menu", async ({ page }) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/agent"))

  const sidebar = page.getByTestId("agent-sidebar")
  await expect(sidebar).toBeVisible({ timeout: 15_000 })
  await expect(sidebar.getByRole("button", { name: /suspend|quarantine|kill/i })).toHaveCount(0)

  await page.getByTestId("agent-actions-menu").click()
  await expect(page.getByTestId("agent-action-kill")).toBeVisible()
  await page.getByTestId("agent-action-kill").click()
  // The kill goes through a confirmation, never straight to the API.
  await expect(page.getByRole("alertdialog")).toContainText("can't be undone")
})

test("agent page — legacy ?tab=audit redirects to Activity filtered to the agent", async ({
  page,
}) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/agent?tab=audit"))
  await expect(page).toHaveURL(new RegExp(`/audit\\?agent=${AGENT_ID}$`), { timeout: 15_000 })
})

test("agent page — legacy ?tab=reach lands on the Overview Locations card", async ({ page }) => {
  await mockProjectShell(page)
  await page.goto(projectUrl("/agent?tab=reach"))
  await expect(page).toHaveURL(/\/agent\?tab=overview#locations$/, { timeout: 15_000 })
  await expect(page.getByTestId("agent-locations")).toBeAttached()
})
