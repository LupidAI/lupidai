import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

const AGENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
const USER_ID  = "11111111-2222-3333-4444-555555555555"

test.beforeEach(async ({ page }) => {
  await mockApi(page)

  // Cohort heatmap payload — one user with two days of activity.
  await page.route("**/api/v1/agents/*/users/activity-matrix**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_id: AGENT_ID,
        from: "2026-04-12",
        to: "2026-05-12",
        limit: 100,
        offset: 0,
        users: [
          {
            agent_user_id: USER_ID,
            canonical_user_id: "alice@example.com",
            display_name: "Alice",
            user_trust: "trusted",
            last_seen_at: "2026-05-12T12:00:00Z",
          },
        ],
        cells: [
          { agent_user_id: USER_ID, date: "2026-05-11", session_count: 1, request_count: 3, tool_call_count: 0 },
          { agent_user_id: USER_ID, date: "2026-05-12", session_count: 2, request_count: 7, tool_call_count: 1 },
        ],
      }),
    })
  })

  // KPI strip data.
  await page.route("**/api/v1/agents/*/analytics**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_id: AGENT_ID,
        from: "2026-04-12",
        to: "2026-05-12",
        bucket_size: "day",
        buckets: [
          { date: "2026-05-11", total_users: 1, anonymous_users: 0, service_users: 0, human_users: 1, total_sessions: 1, total_requests: 3, total_tool_calls: 0 },
          { date: "2026-05-12", total_users: 1, anonymous_users: 0, service_users: 0, human_users: 1, total_sessions: 2, total_requests: 7, total_tool_calls: 1 },
        ],
      }),
    })
  })

  // Per-agent users list (powers RecentUsersPanel + ActiveUserGrid).
  await page.route("**/api/v1/agents/*/users?**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_id: AGENT_ID,
        users: [{
          agent_user_id: USER_ID,
          agent_id: AGENT_ID,
          canonical_user_id: "alice@example.com",
          display_name: "Alice",
          user_trust: "trusted",
          is_anonymous: false,
          first_seen_at: "2026-04-10T00:00:00Z",
          last_seen_at: new Date().toISOString(),
          total_sessions: 3,
          total_requests: 10,
          total_tool_calls: 1,
          current_ip: "10.0.0.1",
          ip_change_count: 0,
        }],
        limit: 50,
        offset: 0,
      }),
    })
  })

  // Single-user GET for the drawer.
  await page.route(`**/api/v1/users/${USER_ID}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agent_user_id: USER_ID,
        tenant_id: "00000000-0000-0000-0000-000000000001",
        agent_id: AGENT_ID,
        canonical_user_id: "alice@example.com",
        display_name: "Alice",
        user_trust: "trusted",
        is_anonymous: false,
        first_seen_at: "2026-04-10T00:00:00Z",
        last_seen_at: "2026-05-12T12:00:00Z",
        total_sessions: 3,
        total_requests: 10,
        total_tool_calls: 1,
        current_ip: "10.0.0.1",
        previous_ip: "10.0.0.2",
        ip_change_count: 1,
      }),
    })
  })

  await page.route(`**/api/v1/users/${USER_ID}/sessions**`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ agent_user_id: USER_ID, sessions: [], limit: 50 }),
    })
  })
})

test("users page renders cohort heatmap once an agent is selected", async ({ page }) => {
  await page.goto("/users")
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1")).toContainText("Users")

  // KPI strip is visible regardless of agent selection.
  await expect(page.getByTestId("user-kpi-strip")).toBeVisible()

  // Filter strip shows the agent picker.
  await expect(page.getByTestId("user-filter-strip")).toBeVisible()

  // Pick the first agent from the AgentPicker. The picker exposes a
  // button trigger; clicking opens a listbox we can select from.
  const pickerTrigger = page.getByRole("button", { name: /select an agent/i })
  await pickerTrigger.click()
  await page.getByRole("option").first().click()

  // Once an agent is selected, the cohort heatmap renders.
  await expect(page.getByTestId("cohort-heatmap")).toBeVisible()
  await expect(page.getByTestId("cohort-heatmap-row")).toHaveCount(1)
})

test("clicking a cohort row opens the user drawer with profile + sessions", async ({ page }) => {
  await page.goto("/users")
  await page.waitForLoadState("networkidle")
  const pickerTrigger = page.getByRole("button", { name: /select an agent/i })
  await pickerTrigger.click()
  await page.getByRole("option").first().click()

  await page.getByTestId("cohort-heatmap-row").click()

  await expect(page.getByTestId("user-drawer")).toBeVisible()
  await expect(page.getByTestId("user-drawer-profile")).toBeVisible()
})
