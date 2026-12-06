/**
 * Task 5.1 (observability-page-plan, 2026-06-05) — Playwright e2e for the
 * unified ObservabilityPage at both workspace and project scope.
 *
 * Coverage (4 cases, per the plan):
 *   1. Project scope — trend / timeline / rail visible, default tab is
 *      `incidents`, switching to `all` writes `?tab=all`, deep-linking
 *      `?panel=firing:<id>` opens the IncidentPanel.
 *   2. Workspace scope — projects rail renders, clicking a row writes
 *      `?project=<id>` (master / detail filter).
 *   3. Trend-band click adds a kind chip — SKIPPED: Task 1.4 (commit
 *      `dad15228`) had to drop per-`<Area>` `onClick` due to a Recharts
 *      v2 incompatibility, so no `trend-band-deny` testid exists. Re-enable
 *      once the Brush UI (Task 1.4b drag-select) is exercisable in a real
 *      browser; the activePayload-based chart-level handler isn't a stable
 *      hit-target for e2e.
 *   4. Deep-link restores full state — chips + trend mode + tab.
 *
 * The dev seed currently has no `test-ws` / `test-project` / `seeded-firing-id`
 * row, so this spec is self-contained: we intercept every `/api/v1/*` route
 * the page hits with `page.route()` and serve canned responses that exercise
 * the rendering paths without needing a backend.
 *
 * Auth is provided by the cached admin storageState (see `login.setup.ts`);
 * we *also* stub `/api/auth/session` for the rare path where the cached
 * session has expired between runs.
 */
import { test, expect, type Page } from "@playwright/test"

import { mockAuthAsAdmin } from "./helpers/api-mock"

// ─── Stub identifiers ─────────────────────────────────────────────────────────
const WS = "test-ws"
const PROJECT = "test-project"
const FIRING = "seeded-firing-id"
const TENANT = "tnt_demo"
const NOW = "2026-06-05T00:00:00Z"

// ─── Per-spec route stubs (avoid `mockApi` which targets the legacy
//     ws_acme / prj_chatbot fixture pair) ────────────────────────────────────
async function stubObservabilityPage(page: Page) {
  await mockAuthAsAdmin(page)

  // ─── Catch-all FIRST (lowest priority — Playwright matches last-
  //     registered first, so this is the fallback for any /api/v1/* path
  //     we haven't explicitly stubbed). Without this, an unstubbed call
  //     reaches the real BFF → 401 → `lib/api.ts:113` does
  //     `window.location.href = "/login?..."` and the test redirects
  //     mid-run. Return a tolerant empty shape on GET, 200-no-op on
  //     everything else.
  await page.route("**/api/v1/**", (route) => {
    const method = route.request().method()
    if (method === "GET") {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({}),
      })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ok: true }),
      })
    }
  })

  // Workspace layout fetch
  await page.route(`**/api/v1/workspaces/${WS}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: WS,
        name: "Test WS",
        slug: "test-ws",
        description: "",
        cascade_tenant_admins: true,
        project_count: 1,
        member_count: 1,
        my_role: "WorkspaceOwner",
        can_create: true,
        status: "healthy",
        created_by_email: "admin@agentum.local",
        tenant_id: TENANT,
        template_id: null,
        created_at: NOW,
        updated_at: NOW,
        deleted_at: null,
        delete_purge_after: null,
      }),
    })
  })

  // Project layout fetch
  await page.route(
    `**/api/v1/workspaces/${WS}/projects/${PROJECT}`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          project_id: PROJECT,
          workspace_id: WS,
          tenant_id: TENANT,
          name: "Test Project",
          slug: "test-project",
          archetype: "internal_copilot",
          agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
          kind: "agent",
          kind_locked_at: null,
          created_at: NOW,
          updated_at: NOW,
          deleted_at: null,
          delete_purge_after: null,
        }),
      })
    },
  )

  // Project layout — effective addons
  await page.route(`**/api/v1/addons/effective/${PROJECT}`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        project_id: PROJECT,
        workspace_id: WS,
        tenant_id: TENANT,
        addons: {
          "addon.audit.core": { enabled: true, source: "tenant", config: {} },
          "addon.detection.alerts": { enabled: true, source: "tenant", config: {} },
          "addon.enforcement.mcp-gateway": { enabled: true, source: "tenant", config: {} },
          "addon.policy.hitl": { enabled: true, source: "tenant", config: {} },
          "addon.identity.byok": { enabled: true, source: "tenant", config: {} },
        },
      }),
    })
  })

  // Workspace posture rollup (drives the ProjectsRail + FleetsEndpointsRail)
  await page.route(`**/api/v1/workspaces/${WS}/posture`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        stat_band: {
          total_devices: 1,
          healthy_devices: 1,
          degraded_devices: 0,
          quiet_devices: 0,
          open_alerts_by_severity: {},
        },
        hot_firings: [],
        projects: [
          {
            project_id: PROJECT,
            name: "Test Project",
            open_critical: 0,
            open_warning: 0,
            silent_devices: 0,
            latest_version: null,
            has_audit_anomaly: false,
            severity_band: "ok",
            device_count: 1,
          },
        ],
        devices_health: [
          {
            device_id: "alice",
            project_id: PROJECT,
            fleet_id: null,
            deny_rate_24h: 0,
            heartbeat_lag_minutes: 0,
            posture_state: "healthy",
            firing_count_24h: 0,
          },
        ],
        fleets: [],
      }),
    })
  })

  // Posture time-series — both workspace + project-scoped variants
  const postureSeriesBody = JSON.stringify({
    bucket_seconds: 3600,
    buckets: [],
  })
  await page.route(
    `**/api/v1/workspaces/${WS}/posture/series**`,
    (route) => {
      route.fulfill({ status: 200, contentType: "application/json", body: postureSeriesBody })
    },
  )
  await page.route(
    `**/api/v1/workspaces/${WS}/projects/${PROJECT}/posture/series**`,
    (route) => {
      route.fulfill({ status: 200, contentType: "application/json", body: postureSeriesBody })
    },
  )

  // IncidentsTab / SignalTab / AllEventsTab — return empty so they render
  // their empty-states without exploding.
  await page.route("**/api/v1/alerts**", (route) => {
    const url = route.request().url()
    // Single-firing lookup (panel deep-link)
    const match = url.match(/\/api\/v1\/alerts\/([^/?]+)(?:\?|$)/)
    if (match && match[1] === FIRING) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          alert_id: FIRING,
          rule_id: "rule-1",
          rule_name: "Seeded firing for e2e",
          severity: "critical",
          status: "open",
          first_seen_at: NOW,
          last_seen_at: NOW,
          occurrence_count: 1,
          dedup_key: "seed",
          device_id: "alice",
          incident_id: null,
          contributing_event_ids: [],
          notes_md: null,
        }),
      })
      return
    }
    // Incident clustering + list fallbacks
    if (url.includes("group_by=incident")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ incidents: [], count: 0 }),
      })
      return
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ alerts: [], total: 0, unacked_count: 0 }),
    })
  })

  // Audit list — both Signal and All tabs hit `/api/v1/audit`.
  await page.route("**/api/v1/audit**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ events: [], total: 0, offset: 0 }),
    })
  })

  // Chrome (workspace switcher / project picker) — wide stubs so nothing
  // 500s and pulls focus.
  await page.route("**/api/v1/workspaces?**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspaces: [
          {
            workspace_id: WS,
            name: "Test WS",
            slug: "test-ws",
            tenant_id: TENANT,
            my_role: "WorkspaceOwner",
            project_count: 1,
            member_count: 1,
            status: "healthy",
            created_at: NOW,
            updated_at: NOW,
          },
        ],
        total: 1,
      }),
    })
  })
  await page.route(`**/api/v1/workspaces/${WS}/projects?**`, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        projects: [
          {
            project_id: PROJECT,
            workspace_id: WS,
            tenant_id: TENANT,
            name: "Test Project",
            slug: "test-project",
            archetype: "internal_copilot",
            agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            kind: "agent",
            created_at: NOW,
            updated_at: NOW,
          },
        ],
        total: 1,
      }),
    })
  })
  // Tenant fetch from the switcher
  await page.route("**/api/v1/tenants/**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tenant_id: TENANT,
        name: "Demo Tenant",
        tier: "pro",
        created_at: NOW,
        updated_at: NOW,
      }),
    })
  })
}

// ─── Tests ───────────────────────────────────────────────────────────────────

test.describe("Observability page", () => {
  test("project scope: trend, tabs, rail, panels", async ({ page }) => {
    await stubObservabilityPage(page)
    await page.goto(`/workspaces/${WS}/projects/${PROJECT}`)

    await expect(page.getByTestId("observability-trend")).toBeVisible()
    await expect(page.getByTestId("observability-timeline")).toBeVisible()
    await expect(page.getByTestId("observability-rail")).toBeVisible()

    // Default tab is Incidents (sticky localStorage default → "incidents").
    // Note: `components/ui/tabs.tsx` is built on Base UI (not Radix), so the
    // active-state attribute is `aria-selected="true"`, not `data-state="active"`.
    await expect(page.getByTestId("tab-trigger-incidents")).toHaveAttribute(
      "aria-selected",
      "true",
    )

    // Switch to All events; URL updates
    await page.getByTestId("tab-trigger-all").click()
    await expect(page).toHaveURL(/[?&]tab=all/)

    // Open incident panel via deep-link
    await page.goto(
      `/workspaces/${WS}/projects/${PROJECT}?panel=firing:${FIRING}`,
    )
    await expect(page.getByTestId("incident-panel-title")).toBeVisible()
    await expect(page.getByTestId("incident-panel-open-full")).toHaveAttribute(
      "href",
      `/alerts/${FIRING}`,
    )
  })

  test("workspace scope: projects rail + master/detail", async ({ page }) => {
    await stubObservabilityPage(page)
    await page.goto(`/workspaces/${WS}`)

    await expect(page.getByTestId("observability-rail")).toBeVisible()

    // Click a project row; URL gains ?project=
    const firstProject = page.locator("[data-testid^='project-row-']").first()
    await expect(firstProject).toBeVisible()
    await firstProject.click()
    await expect(page).toHaveURL(/[?&]project=/)
  })

  // Skipped — see file header: TrendChart lost its per-Area `onClick` /
  // `trend-band-deny` hit-target in Task 1.4 (commit `dad15228`) due to a
  // Recharts v2 incompatibility. Re-enable when Task 1.4b's Brush UI is
  // wired with a stable e2e affordance.
  test.skip("trend band click adds kind chip", async ({ page }) => {
    await stubObservabilityPage(page)
    await page.goto(`/workspaces/${WS}/projects/${PROJECT}`)
    await page.locator("[data-testid='trend-band-deny']").first().click({ force: true })
    await expect(page).toHaveURL(/[?&]kind=deny/)
  })

  test("deep-link restores full state", async ({ page }) => {
    await stubObservabilityPage(page)
    await page.goto(
      `/workspaces/${WS}/projects/${PROJECT}?since=24h&kind=deny&endpoint=alice&tab=all&trend=multiline`,
    )
    await expect(page.getByTestId("chip-kind-deny")).toBeVisible()
    await expect(page.getByTestId("chip-endpoint-alice")).toBeVisible()
    await expect(page.getByTestId("trend-mode-multiline")).toHaveAttribute(
      "aria-pressed",
      "true",
    )
    await expect(page.getByTestId("tab-trigger-all")).toHaveAttribute(
      "aria-selected",
      "true",
    )
  })
})
