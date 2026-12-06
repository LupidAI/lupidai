/**
 * WS-MC-FE-03 — `/devices` route + EnrollDeviceSheet project-scoped mint.
 * Updated for the UX overhaul (UX-40 / UX-22, W3-T7).
 *
 * Assertions:
 *  1. Endpoint kind project: `/devices` renders header → health band → list
 *     (populated when the stub returns rows) and the "Enroll device" CTA
 *     opens the sheet.
 *  2. Health-band tiles filter the list through `?state=`; the fleet name
 *     links to the fleet page; "Engine settings" opens the sheet with the
 *     existing forms.
 *  3. Agent kind project: `/devices` returns Next's notFound() shell.
 *  4. Enrol sheet from `EndpointProjectHome`: generating a token POSTs to
 *     `/launcher/enrol-token` with `workspace_id` and `project_id`. UX-50
 *     (W5-T4): the install command is the one artifact shown by default;
 *     the raw token only appears behind "Show raw token".
 *  5. Sidebar Devices link → resolves to the page (no 404).
 *  6. `/endpoints` redirects to `/devices` (the old three-tab shell is gone).
 *  7. `?enroll=1` on Devices (the palette / nav "Enroll device" action)
 *     opens the sheet titled "Enroll device".
 */
import { test, expect, type Page } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const NOW = Date.now()
const minutesAgo = (n: number) => new Date(NOW - n * 60_000).toISOString()

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  // Fleets + engine policy are not part of the default `mockApi()` fixture.
  await page.route("**/api/v1/workspaces/*/projects/*/fleets", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([
        { id: "fleet_canary", project_id: "prj_chatbot", name: "Canary", created_at: minutesAgo(600) },
        { id: "fleet_empty", project_id: "prj_chatbot", name: "Spare", created_at: minutesAgo(600) },
      ]),
    })
  })
  await page.route("**/api/v1/workspaces/*/projects/*/engine-policy", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        target_version: "2.1.1",
        min_version: null,
        auto_upgrade: false,
        latest_available: { "linux-x86_64": "2.1.1" },
      }),
    })
  })
})

/** Two devices: one fresh (Active) in the Canary fleet, one Silent and unfleeted. */
async function mockTwoDevices(page: Page) {
  await page.route("**/api/v1/devices**", (route) => {
    const method = route.request().method()
    if (method !== "GET") {
      route.fulfill({ status: 200, contentType: "application/json", body: "{}" })
      return
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        devices: [
          {
            device_id: "dev_abcd1234efgh5678",
            machine_hostname: "laptop-jane",
            platform: "linux",
            status: "active",
            launcher_version: "0.1.0",
            policy_version: "v17",
            last_heartbeat_at: minutesAgo(1),
            fleet_id: "fleet_canary",
            fleet_name: "Canary",
          },
          {
            device_id: "dev_silent9999",
            machine_hostname: "laptop-quiet",
            platform: "linux",
            status: "active",
            launcher_version: "0.1.0",
            policy_version: "v17",
            last_heartbeat_at: minutesAgo(120),
            fleet_id: null,
          },
        ],
        total: 2,
      }),
    })
  })
}

test("endpoint /devices page renders header + health band + list, and opens the enroll sheet", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await mockTwoDevices(page)

  await page.goto(projectUrl("/devices"))

  await expect(page.getByTestId("project-devices-page")).toBeVisible({
    timeout: 15_000,
  })
  // Header with the count, then the health band, then the list.
  await expect(page.getByTestId("devices-page-header")).toContainText("Devices")
  await expect(page.getByTestId("devices-count")).toHaveText("2 devices")
  await expect(page.getByTestId("endpoints-stat-band")).toHaveAttribute("data-total", "2")
  await expect(page.getByTestId("endpoints-stat-active")).toContainText("1")
  await expect(page.getByTestId("endpoints-stat-silent")).toContainText("1")
  await expect(page.getByTestId("devices-list").first()).toBeVisible()
  await expect(page.getByTestId("device-row-dev_abcd1234efgh5678")).toBeVisible()

  // Engine summary line is below the band, not above the H1.
  await expect(page.getByTestId("engine-settings-summary")).toContainText("Engine 2.1.1")
  await expect(page.getByTestId("engine-settings-summary")).toContainText("Auto-upgrade off")
  const headerBox = await page.getByTestId("devices-page-header").boundingBox()
  const summaryBox = await page.getByTestId("engine-settings-summary").boundingBox()
  expect(summaryBox!.y).toBeGreaterThan(headerBox!.y)

  // Enroll CTA opens the sheet body, titled "Enroll device" (glossary).
  await page.getByTestId("enrol-device-cta").click()
  await expect(page.getByTestId("enroll-device-body")).toBeVisible()
  await expect(page.getByTestId("enroll-device-title")).toHaveText("Enroll device")
})

test("health-band tiles filter the list via ?state=, fleet name links to the fleet page", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await mockTwoDevices(page)

  await page.goto(projectUrl("/devices"))
  await expect(page.getByTestId("device-row-dev_silent9999")).toBeVisible({
    timeout: 15_000,
  })

  // Fleet grouping: the Canary header links to the fleet page; Spare is
  // empty and collapsed into the "1 empty fleet" line.
  await expect(page.getByTestId("fleet-section-fleet_canary-link")).toHaveAttribute(
    "href",
    /\/fleets\/fleet_canary$/,
  )
  await expect(page.getByTestId("fleet-section-fleet_canary-activity-link")).toHaveAttribute(
    "href",
    /\/audit\?fleet_id=fleet_canary$/,
  )
  await expect(page.getByTestId("fleet-sections-empty-toggle")).toContainText("1 empty fleet")

  // Click the Silent tile → only the silent device remains.
  await page.getByTestId("endpoints-stat-silent").click()
  await expect(page).toHaveURL(/[?&]state=silent/)
  await expect(page.getByTestId("devices-state-filter")).toBeVisible()
  await expect(page.getByTestId("device-row-dev_silent9999")).toBeVisible()
  await expect(page.getByTestId("device-row-dev_abcd1234efgh5678")).toHaveCount(0)

  // Clear → both rows return.
  await page.getByTestId("devices-state-filter-clear").click()
  await expect(page).not.toHaveURL(/state=/)
  await expect(page.getByTestId("device-row-dev_abcd1234efgh5678")).toBeVisible()
})

test("Engine settings opens a sheet with the project + fleet forms", async ({ page }) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await mockTwoDevices(page)

  await page.goto(projectUrl("/devices"))
  await expect(page.getByTestId("engine-settings-cta")).toBeVisible({ timeout: 15_000 })
  await page.getByTestId("engine-settings-cta").click()

  await expect(page.getByTestId("engine-settings-sheet")).toBeVisible()
  await expect(page.getByTestId("engine-policy-card")).toBeVisible()
  await expect(page.getByTestId("engine-target-input")).toHaveValue("2.1.1")
  await expect(page.getByTestId("engine-fleet-select")).toBeVisible()
  await expect(page.getByTestId("engine-latest-available")).toContainText("linux-x86_64: 2.1.1")
})

test("agent /devices page is not found (notFound())", async ({ page }) => {
  await mockProjectShell(page, { kind: "agent" })

  await page.goto(projectUrl("/devices"))

  // DevicesList chrome must not render. The Next default 404 page is
  // produced by `notFound()` — we don't assert the exact body since the
  // route still returns 200 (Next renders the not-found UI at the same
  // URL). The contract is "no DevicesList surface".
  await expect(page.getByTestId("project-devices-page")).toHaveCount(0)
  await expect(page.getByTestId("devices-list")).toHaveCount(0)
})

test("endpoint project home — enrol sheet POSTs to /launcher/enrol-token with workspace + project", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })

  // Capture the launcher POST body so we can assert the project context
  // is threaded through correctly.
  const launcherCalls: Array<Record<string, unknown>> = []
  await page.route("**/api/v1/launcher/enrol-token**", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>
    launcherCalls.push(body)
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        id: "tok_enrol_stub",
        plaintext_key: "lupid_enrol_LIVE_token_value_xyz",
        expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      }),
    })
  })

  await page.goto(projectUrl("/"))

  await expect(page.getByTestId("endpoint-project-home")).toBeVisible({
    timeout: 15_000,
  })

  // Open the sheet from the home page CTA.
  await page.getByTestId("endpoint-project-enrol-cta").click()
  await expect(page.getByTestId("enroll-device-body")).toBeVisible()

  // Fill the device name and mint.
  await page.getByTestId("device-name-input").fill("laptop-jane")
  await page.getByTestId("generate-token-btn").click()

  // UX-50: the install command is the primary artifact and the only token
  // visible by default; the raw token sits behind "Show raw token".
  await expect(page.getByTestId("enroll-command")).toBeVisible({ timeout: 15_000 })
  await expect(page.getByTestId("enroll-command")).toContainText("/engine/install.sh")
  await expect(page.getByTestId("token-card")).toHaveCount(0)
  await expect(page.getByTestId("enroll-waiting-footer")).toContainText(
    "Waiting for the device to connect",
  )
  await page.getByTestId("show-raw-token-toggle").click()
  await expect(page.getByTestId("token-card")).toContainText(
    "lupid_enrol_LIVE_token_value_xyz",
  )

  // Verify the launcher route was hit with project + workspace ids.
  expect(launcherCalls.length).toBeGreaterThanOrEqual(1)
  const last = launcherCalls[launcherCalls.length - 1]
  expect(last.workspace_id).toBe("ws_acme")
  expect(last.project_id).toBe("prj_chatbot")
  expect(last.scope).toBe("single")
  expect(typeof last.label).toBe("string")
  expect(typeof last.expires_at).toBe("string")
})

test("FE-02 sidebar Devices link resolves to the /devices page", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })

  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Click the sidebar Devices tab and confirm the list surface mounts.
  await page.getByTestId("project-tab-devices").click()
  await expect(page.getByTestId("project-devices-page")).toBeVisible({
    timeout: 15_000,
  })
})

test("/endpoints redirects to /devices (UX-22)", async ({ page }) => {
  await mockProjectShell(page, { kind: "endpoint" })

  await page.goto(projectUrl("/endpoints"))
  await expect(page).toHaveURL(/\/devices$/, { timeout: 15_000 })
  await expect(page.getByTestId("project-devices-page")).toBeVisible({
    timeout: 15_000,
  })
})

test("?enroll=1 on Devices opens the Enroll device sheet (palette action)", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await mockTwoDevices(page)

  await page.goto(projectUrl("/devices?enroll=1"))
  await expect(page.getByTestId("enroll-device-body")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("enroll-device-title")).toHaveText("Enroll device")
  await expect(page.getByTestId("enroll-device-body")).not.toContainText(
    /operator-scoped|PDP|TLS interception/,
  )
})
