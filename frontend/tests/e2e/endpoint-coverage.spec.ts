/**
 * WS-MC-FE-05 — Endpoint coverage panels mount on endpoint-mode surfaces.
 *
 * Scope (matches the spec's manual smoke §7.3):
 *   1. Endpoint-mode project home renders:
 *        - the sky-toned `endpoint-coverage-empty` state when the WS-MC-08
 *          audit route returns zero events
 *        - the `endpoint-conversations-empty` state with the same zero
 *          payload
 *   2. Endpoint-mode project home renders the populated panel
 *      (`endpoint-coverage-panel` + `endpoint-coverage-rate`) when the
 *      WS-MC-08 route returns a small `intercepted`-only event fixture.
 *   3. `/devices` renders the strip-mode panel and the table column
 *      "Coverage" with a `device-coverage-badge` cell per row.
 *
 * Doesn't exercise:
 *   - The real backend WS-MC-08 dispatch (covered by the Rust unit tests
 *     at `crates/agentum-api/src/routes/projects_audit.rs`).
 *   - Sparkline pixel-level rendering (out of scope; the test asserts
 *     the testid is present).
 *   - SSE live-ticker upgrade (explicitly deferred per spec §4.2).
 *
 * The mocks stub the project as `kind = "endpoint"` so the
 * `EndpointProjectHome` branch fires and `/devices` doesn't 404.
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const STUB_WS = "ws_acme"
const STUB_PROJECT = "prj_chatbot"
const STUB_TENANT = "tnt_demo"

async function stubProjectAuditEvents(
  page: Page,
  body: { events: unknown[]; total?: number; kind?: "agent" | "endpoint" },
) {
  await page.route(
    `**/api/v1/workspaces/${STUB_WS}/projects/${STUB_PROJECT}/audit/events*`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          project_id: STUB_PROJECT,
          kind: body.kind ?? "endpoint",
          events: body.events,
          total: body.total ?? body.events.length,
        }),
      })
    },
  )
}

async function stubDevicesList(
  page: Page,
  devices: Array<{
    device_id: string
    machine_hostname: string
    platform: string
    status: string
    launcher_version?: string
    last_heartbeat_at?: string | null
    enrolled_at?: string
    installed_agents?: string[]
  }>,
) {
  await page.route("**/api/v1/devices*", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        devices: devices.map((d) => ({
          tenant_id: STUB_TENANT,
          project_id: STUB_PROJECT,
          enrolled_at: d.enrolled_at ?? "2026-05-29T00:00:00Z",
          last_heartbeat_at: d.last_heartbeat_at ?? null,
          installed_agents: d.installed_agents ?? [],
          launcher_version: d.launcher_version ?? "0.1.0",
          ...d,
        })),
        total: devices.length,
      }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("endpoint-mode project home renders the sky-toned empty coverage state when no events land", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await stubProjectAuditEvents(page, { events: [] })

  await page.goto(projectUrl("/"))

  // Endpoint-mode home shell mounted.
  await expect(page.getByTestId(`project-home-chatbot`)).toBeVisible({
    timeout: 10_000,
  })

  // Sky-toned empty state — L4 lock: matches `InterceptionHealthPanel`'s
  // `never_seen` tone, not rose. We assert the testid is present and the
  // panel-mode chrome ("Waiting for first device traffic" headline) is
  // visible.
  await expect(page.getByTestId("endpoint-coverage-empty")).toBeVisible()
  await expect(
    page.getByText(/Waiting for first device traffic/i),
  ).toBeVisible()

  // Conversations slot likewise renders its empty state.
  await expect(
    page.getByTestId("endpoint-conversations-empty"),
  ).toBeVisible()
})

test("endpoint-mode project home renders the populated coverage panel when events arrive", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })

  const now = new Date().toISOString()
  await stubProjectAuditEvents(page, {
    events: [
      // Three intercepted events on the same device — exercises the
      // rate% headline (100% intercepted, 3 / 3 events).
      {
        tenant_id: STUB_TENANT,
        device_id: "dev-laptop-1",
        agent_id: "agent-1",
        event_id: "evt-1",
        occurred_at: now,
        kind: "prompt_captured",
        severity: "info",
        pii_kinds: [],
        segment_id: "seg-1",
        payload: { type: "prompt_captured", model: "claude-3-5-sonnet" },
      },
      {
        tenant_id: STUB_TENANT,
        device_id: "dev-laptop-1",
        agent_id: "agent-1",
        event_id: "evt-2",
        occurred_at: now,
        kind: "tool_call_observed",
        severity: "info",
        pii_kinds: [],
        segment_id: "seg-1",
        payload: { type: "tool_call_observed" },
      },
      {
        tenant_id: STUB_TENANT,
        device_id: "dev-laptop-1",
        agent_id: "agent-1",
        event_id: "evt-3",
        occurred_at: now,
        kind: "decision_emitted",
        severity: "info",
        pii_kinds: [],
        segment_id: "seg-1",
        payload: { type: "decision_emitted", decision: "allow" },
      },
    ],
  })

  await page.goto(projectUrl("/"))

  // The card variant renders + the rate testid is present + sparkline
  // testid is present.
  await expect(page.getByTestId("endpoint-coverage-panel")).toBeVisible({
    timeout: 10_000,
  })
  await expect(page.getByTestId("endpoint-coverage-rate")).toBeVisible()
  await expect(page.getByTestId("endpoint-coverage-sparkline")).toBeVisible()

  // 3 of 3 events are intercepted, none passthrough, none gap.
  await expect(page.getByTestId("endpoint-coverage-intercepted")).toHaveText("3")
  await expect(page.getByTestId("endpoint-coverage-passthrough")).toHaveText("0")
  await expect(page.getByTestId("endpoint-coverage-gap")).toHaveText("0")

  // Conversations timeline picks up the same fixture (3 events on one
  // device-agent pair within the 30s gap → 1 conversation row).
  await expect(
    page.getByTestId("endpoint-conversations-timeline"),
  ).toBeVisible()
})

test("/devices renders the strip-mode coverage panel + a Coverage column with per-row badges", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })

  const now = new Date().toISOString()
  await stubDevicesList(page, [
    {
      device_id: "dev-laptop-1",
      machine_hostname: "laptop-1.acme.local",
      platform: "darwin-arm64",
      status: "active",
      last_heartbeat_at: now,
    },
    {
      device_id: "dev-vdi-2",
      machine_hostname: "vdi-2.acme.local",
      platform: "linux-x86_64",
      status: "active",
      last_heartbeat_at: now,
    },
  ])

  // One intercepted event for dev-laptop-1; nothing for dev-vdi-2 (badge
  // should show the muted "no traffic" pill, NOT rose — L4 lock).
  await stubProjectAuditEvents(page, {
    events: [
      {
        tenant_id: STUB_TENANT,
        device_id: "dev-laptop-1",
        agent_id: "agent-1",
        event_id: "evt-1",
        occurred_at: now,
        kind: "prompt_captured",
        severity: "info",
        pii_kinds: [],
        segment_id: "seg-1",
        payload: { type: "prompt_captured" },
      },
    ],
  })

  await page.goto(projectUrl("/devices"))

  // Strip-mode coverage panel above the table.
  await expect(page.getByTestId("endpoint-coverage-strip")).toBeVisible({
    timeout: 10_000,
  })

  // "Coverage" column header present.
  await expect(
    page.getByRole("columnheader", { name: /coverage/i }),
  ).toBeVisible()

  // Per-row testid present for both devices.
  await expect(
    page.getByTestId("device-row-dev-laptop-1-coverage"),
  ).toBeVisible()
  await expect(
    page.getByTestId("device-row-dev-vdi-2-coverage"),
  ).toBeVisible()

  // dev-laptop-1's badge shows the intercepted state.
  const laptopBadge = page
    .getByTestId("device-row-dev-laptop-1-coverage")
    .getByTestId("device-coverage-badge")
  await expect(laptopBadge).toHaveAttribute("data-coverage-state", "intercepted")

  // dev-vdi-2's badge shows "none" (no events) — muted, NOT rose.
  const vdiBadge = page
    .getByTestId("device-row-dev-vdi-2-coverage")
    .getByTestId("device-coverage-badge")
  await expect(vdiBadge).toHaveAttribute("data-coverage-state", "none")
})
