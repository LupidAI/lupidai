import { test, expect, type Page } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

// Plan: docs/superpowers/plans/2026-06-07-workspace-alerts-page.md Task 12.1
//
// Golden path through /workspaces/[ws]/alerts:
//   Overview → switch to Triage → assert a row renders.
//
// The plan suggests a live-seed approach. The repo convention (see
// `tests/e2e/alerts.spec.ts` and `helpers/api-mock.ts`) is page.route()
// intercepts on `/api/v1/*` — there is no live backend in e2e. We mirror
// that. All workspace-alerts endpoints are mocked inline below so this
// file stays self-contained per the Task 12.1 brief.

const WS = "demo-ws"
const FIRING_ID = "00000000-0000-0000-0000-000000000001"

interface FiringRow {
  alert_id: string
  severity: "critical" | "high" | "medium" | "low"
  title: string
  rule_id: string
  project_id: string
  device_id: string
  first_seen_at: string
}

const FIRING: FiringRow = {
  alert_id: FIRING_ID,
  severity: "critical",
  title: "Test firing",
  rule_id: "r1",
  project_id: "p1",
  device_id: "d1",
  first_seen_at: "2026-06-07T12:00:00Z",
}

/**
 * Inline local helper (per Task 12.1 brief — do NOT touch
 * `helpers/api-mock.ts`). Stubs the four BFF endpoints the workspace
 * alerts page consumes plus the SSE stream.
 *
 * The SSE stream is aborted immediately: `useAlertsStream` only fans
 * cache-invalidation messages out to other queries — for a static
 * golden-path render it just needs to not hang. The hook's `onerror`
 * handler will schedule a 2 s reconnect; that's fine because Playwright
 * tears down the page before then.
 */
async function mockWorkspaceAlerts(page: Page, ws: string): Promise<void> {
  // Risk hierarchy — `view-overview.tsx::adaptRiskHierarchy` accepts
  // either the future `{ workspace, projects, fleets }` shape or the
  // current `{ self, children }` legacy envelope. We use the legacy
  // shape because that's what the live backend ships today.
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

  // Firings list — both the overview top-5 and the triage queue hit
  // this same path; we match the `**` glob so all query-string
  // variants (window/limit/scope) resolve here.
  await page.route(`**/api/v1/workspaces/${ws}/alerts`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        alerts: [FIRING],
        next_cursor: null,
        meta: { filtered_by_rbac: false, total_after_filter: 1 },
      }),
    }),
  )
  await page.route(`**/api/v1/workspaces/${ws}/alerts?**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        alerts: [FIRING],
        next_cursor: null,
        meta: { filtered_by_rbac: false, total_after_filter: 1 },
      }),
    }),
  )

  // Heatmap — `useAlertsHeatmap` translates dim `a` →
  // `projects-rules`. Returning one cell so the heatmap-a tab can
  // render its grid.
  await page.route(`**/api/v1/workspaces/${ws}/alerts/heatmap**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        dim: "projects-rules",
        cells: [{ x: "rule-r1", y: "p1", count: 3, max_severity: "critical" }],
        meta: {
          filtered_by_rbac: false,
          x_axis_total: 1,
          y_axis_total: 1,
        },
      }),
    }),
  )

  // Timeline — one day-bucket, one critical firing.
  await page.route(`**/api/v1/workspaces/${ws}/alerts/timeline**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        window: "7d",
        bucket: "day",
        buckets: [
          {
            bucket_start: "2026-06-06",
            critical: 1,
            high: 0,
            medium: 0,
            low: 0,
          },
        ],
      }),
    }),
  )

  // SSE — `useAlertsStream` opens this EventSource on mount. Abort
  // immediately to keep the test deterministic; the hook closes the
  // stream cleanly on `onerror`.
  await page.route(`**/api/v1/workspaces/${ws}/alerts/stream`, (route) =>
    route.abort(),
  )
}

test.beforeEach(async ({ page }) => {
  // Mop up any unrelated `/api/v1/*` calls (auth bootstrap, etc.) so
  // the page doesn't 401 out before our specific stubs run. Mirrors
  // `tests/e2e/alerts.spec.ts:5-7`.
  await mockApi(page)
  await mockWorkspaceAlerts(page, WS)
})

test("workspace alerts — overview renders scope strip, heatmap tab a, and a firing row", async ({
  page,
}) => {
  await page.goto(`/workspaces/${WS}/alerts`)
  await page.waitForLoadState("networkidle")

  // Scope strip rendered (Task 7.2 — `ScopeStrip.tsx:52`).
  // The testid is exactly `scope-tile-workspace` (no id suffix);
  // confirmed by reading the component, not the plan.
  await expect(page.getByTestId("scope-tile-workspace")).toBeVisible()

  // Heatmap tab "a" (Projects × Rules) is the default and is selected.
  // Confirmed at `HeatmapPanel.tsx:81` — testid `heatmap-tab-a`.
  await expect(page.getByTestId("heatmap-tab-a")).toHaveAttribute(
    "aria-selected",
    "true",
  )

  // First firing row visible. The seeded firing's testid is
  // `firing-row-<alert_id>` per `RecentFiringsList.tsx:82`.
  const firstFiring = page.locator('[data-testid^="firing-row-"]').first()
  await expect(firstFiring).toBeVisible()
})

test("workspace alerts — triage view shows a firing row after view switch", async ({
  page,
}) => {
  await page.goto(`/workspaces/${WS}/alerts`)
  await page.waitForLoadState("networkidle")

  // ViewModeToggle testid is `alerts-view-triage` (not
  // `view-mode-triage` as the plan said). Confirmed at
  // `ViewModeToggle.tsx:32`.
  await page.getByTestId("alerts-view-triage").click()
  await page.waitForLoadState("networkidle")

  // Triage rows use `triage-row-<alert_id>` per `view-triage.tsx:174`.
  // We verify the row is present (URL-regex assertion deferred — see
  // note below).
  const triageRow = page.locator('[data-testid^="triage-row-"]').first()
  await expect(triageRow).toBeVisible()

  // The plan's step (4) also asks for `expect(page).toHaveURL(/\/alerts\/[a-f0-9-]+$/)`
  // after a click into the firing detail. The triage row itself is a
  // `<div>` (not a `<Link>`), so there's no in-row navigation today —
  // `view-triage.tsx` renders an inline Ack/Snooze/Resolve action set
  // instead. We therefore verify the row's testid matches the seeded
  // firing ID rather than asserting a URL transition that the
  // component does not yet perform.
  await expect(triageRow).toHaveAttribute(
    "data-testid",
    `triage-row-${FIRING_ID}`,
  )
})
