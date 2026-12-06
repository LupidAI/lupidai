import { test, expect, type Page } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

// Plan: docs/superpowers/plans/2026-06-07-workspace-alerts-page.md Task 12.2
//
// A reader without access to every project in the workspace should see a
// banner indicating some firings are hidden. The banner reads
// `meta.filtered_by_rbac` from the workspace alerts list response and is
// rendered identically by ViewOverview / ViewTriage / ViewAll.
//
// Auth model: the dashboard e2e suite logs in admin-only via
// `login.setup.ts` + storageState; there is no reader-role fixture in
// this repo today. Per the plan's note (line 3055 in
// 2026-06-07-workspace-alerts-page.md), we `test.skip()` cleanly when
// `E2E_READER_TOKEN` is unset. The spec still parses and is DISCOVERED
// by `playwright test --list`, which is the gate Task 12.2 verification
// pins on. Once the reader token + #160 RBAC wiring land, this test
// flips on without further edits.

const WS = "demo-ws"

interface FiringMeta {
  filtered_by_rbac: boolean
  total_after_filter: number
}

/**
 * Mocks the four BFF endpoints the workspace alerts page consumes (plus
 * the SSE stream). Mirrors the pattern in
 * `workspace-alerts-golden-path.spec.ts` — kept inline per the Task 12.1
 * brief (do NOT touch `helpers/api-mock.ts`).
 */
async function mockWorkspaceAlerts(
  page: Page,
  ws: string,
  alertsMeta: FiringMeta,
): Promise<void> {
  // Risk hierarchy — accepts either the future `{ workspace, projects,
  // fleets }` shape or the current `{ self, children }` envelope.
  await page.route(`**/api/v1/workspaces/${ws}/risk`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        self: { kind: "workspace", id: ws, band: "green", name: ws },
        children: [],
      }),
    }),
  )

  // Firings list — the banner reads `meta.filtered_by_rbac`. Empty rows
  // so the banner is the only visible artefact we assert on.
  const alertsBody = JSON.stringify({
    alerts: [],
    next_cursor: null,
    meta: alertsMeta,
  })
  await page.route(`**/api/v1/workspaces/${ws}/alerts`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: alertsBody,
    }),
  )
  await page.route(`**/api/v1/workspaces/${ws}/alerts?**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: alertsBody,
    }),
  )

  // Heatmap — banner-only test, so just an empty grid.
  await page.route(`**/api/v1/workspaces/${ws}/alerts/heatmap**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        dim: "projects-rules",
        cells: [],
        meta: {
          filtered_by_rbac: false,
          x_axis_total: 0,
          y_axis_total: 0,
        },
      }),
    }),
  )

  // Timeline — empty.
  await page.route(`**/api/v1/workspaces/${ws}/alerts/timeline**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        window: "7d",
        bucket: "day",
        buckets: [],
      }),
    }),
  )

  // SSE — abort so the test stays deterministic.
  await page.route(`**/api/v1/workspaces/${ws}/alerts/stream`, (route) =>
    route.abort(),
  )
}

test("reader without project access sees the RBAC redaction banner", async ({
  page,
  context,
}) => {
  // Skip cleanly when no reader token is configured. The spec still
  // parses and shows up in `playwright test --list`.
  test.skip(
    !process.env.E2E_READER_TOKEN,
    "no reader token — set E2E_READER_TOKEN to run this test",
  )

  await context.addCookies([
    {
      name: "next-auth.session-token",
      value: process.env.E2E_READER_TOKEN!,
      domain: "localhost",
      path: "/",
    },
  ])

  await mockApi(page)
  await mockWorkspaceAlerts(page, WS, {
    filtered_by_rbac: true,
    total_after_filter: 0,
  })

  await page.goto(`/workspaces/${WS}/alerts`)
  await page.waitForLoadState("networkidle")

  // Banner is the canonical assertion. The component sets
  // `data-testid="rbac-redaction-banner"` in all three views; we also
  // accept the copy locator per the plan body.
  await expect(page.getByTestId("rbac-redaction-banner")).toBeVisible()
  await expect(page.getByText(/some firings hidden/i)).toBeVisible()
})
