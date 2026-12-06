import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * R25 — rule firing observability e2e.
 *
 * Covers the four operator touch-points added in R25:
 *   (a) rules list shows a Triggered column ("Never" vs count · relative)
 *   (b) clicking the Triggered cell routes to /alerts?rule=<id>
 *   (c) the Alerts source segmented control toggles ?source=
 *   (d) rule-detail Firings section renders zero-state and populated state
 *
 * Selectors are all data-testid (the alert-rules surface is testid-only
 * by audit decision). Routes for /alert-rules + /alerts are registered
 * AFTER mockApi() so they win over the generic globs (Playwright matches
 * last-registered first).
 *
 * NOTE: written-not-run by design. The deployed backend is rebuilt from
 * this branch by the orchestrator; Playwright runs later.
 */

const NEVER_RULE = {
  rule_id: "rule-never",
  name: "never fired rule",
  enabled: true,
  match_predicate: { leaf: { field: "event_type", op: "eq", value: "login" } },
  metric: "count",
  metric_arg: null,
  group_by: null,
  window_secs: 300,
  threshold: 5,
  plane: "streaming",
  schedule_secs: null,
  action: {
    alert_type: "login_surge",
    severity: "warning",
    title_template: "login surge",
    dedup_key_template: "{agent_id}",
    suppress_system: false,
  },
  created_at: "2026-05-10T00:00:00Z",
  updated_at: "2026-05-10T00:00:00Z",
  firings: {
    count: 0,
    total_occurrences: 0,
    last_fired_at: null,
    open_count: 0,
  },
}

const FIRED_RULE = {
  ...NEVER_RULE,
  rule_id: "rule-fired",
  name: "tool deny surge",
  action: { ...NEVER_RULE.action, alert_type: "tool_deny_surge" },
  firings: {
    count: 3,
    total_occurrences: 7,
    last_fired_at: new Date(Date.now() - 5 * 60_000).toISOString(),
    open_count: 2,
  },
}

const RULE_ALERTS = {
  alerts: [
    {
      alert_id: "alrt_r25_1",
      agent_id: "agt_1",
      alert_type: "tool_deny_surge",
      severity: "critical" as const,
      title: "Tool deny surge on payments-agent",
      detail: { source: "tenant_rule", rule_id: "rule-fired" },
      ts: new Date(Date.now() - 5 * 60_000).toISOString(),
      first_seen_at: new Date(Date.now() - 5 * 60_000).toISOString(),
      last_seen_at: new Date(Date.now() - 60_000).toISOString(),
      occurrence_count: 4,
      acked: false,
    },
  ],
  total: 1,
  unacked_count: 1,
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)

  // `(?!schema|preview|test)` is load-bearing: `[^/]+$` alone also
  // swallows `/alert-rules/schema`, returning a rule object where the
  // builder expects an AlertRuleSchema → the builder throws before the
  // Firings panel mounts and the rule-detail Firings specs fail. The
  // exclusion lets mockApi's schema handler resolve. `/preview` is
  // additionally handled by the dedicated route registered last.
  await page.route(/\/api\/v1\/alert-rules\/(?!schema|preview|test)[^/]+$/, (route) => {
    const id = decodeURIComponent(
      new URL(route.request().url()).pathname.split("/").pop() ?? "",
    )
    const rule = id === "rule-fired" ? FIRED_RULE : NEVER_RULE
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(rule),
    })
  })

  // List route — regex (not the `**/api/v1/alert-rules` glob) so it also
  // matches when the client appends a query string, but NOT
  // `/alert-rules/<id>` (handled by the single-rule route above; Playwright
  // last-registered-wins, so this is registered after it).
  await page.route(/\/api\/v1\/alert-rules(\?.*)?$/, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        rules: [NEVER_RULE, FIRED_RULE],
        total: 2,
      }),
    })
  })

  // Scoped alerts list — returns the rule's alerts when rule_id is
  // present, empty otherwise. Registered after mockApi's alerts glob.
  await page.route("**/api/v1/alerts**", (route) => {
    const url = route.request().url()
    if (url.includes("/alerts/dlq")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ dlq: [], total: 0 }),
      })
      return
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(
        url.includes("rule_id=rule-fired")
          ? RULE_ALERTS
          : { alerts: [], total: 0, unacked_count: 0 },
      ),
    })
  })

  // R25 — the rule-edit screen renders the builder, whose live preview
  // makes ONE POST /alert-rules/preview. Registered LAST so it wins
  // over the `/alert-rules/[^/]+$` single-rule regex above.
  await page.route("**/api/v1/alert-rules/preview", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        matched: 1,
        total: 3,
        window: {
          from: "2026-05-16T00:00:00Z",
          to: "2026-05-16T01:00:00Z",
        },
        samples: [],
      }),
    })
  })
})

test("rules list — Triggered column shows Never and count, links to /alerts?rule=", async ({
  page,
}) => {
  await page.goto("/alert-rules")
  await page.waitForLoadState("networkidle")

  // Never-fired rule renders the muted "Never".
  const neverCell = page.locator("[data-testid='rule-triggered-rule-never']")
  await expect(neverCell).toContainText("Never")

  // Fired rule renders "× <count>".
  const firedCell = page.locator("[data-testid='rule-triggered-rule-fired']")
  await expect(firedCell).toContainText("× 3")

  // Clicking it routes to the alerts triage UI scoped to the rule.
  await firedCell.click()
  // The Triggered cell deep-links to the rule-scoped alerts view. We
  // assert the navigation target here (the behaviour this test owns).
  // The destination chip itself — rendering "rule-fired" from ?rule= and
  // clearing — is fully covered by the dedicated direct-navigation test
  // below; re-asserting it here after an SPA <Link> click into the heavy,
  // SSE-driven Alerts page only adds nav-timing flakiness, not coverage.
  await page.waitForURL("**/alerts?rule=rule-fired")
})

test("alerts page — source segmented control toggles ?source=", async ({
  page,
}) => {
  await page.goto("/alerts")
  await page.waitForLoadState("networkidle")

  await expect(
    page.locator("[data-testid='alert-source-filter']"),
  ).toBeVisible()

  await page.locator("[data-testid='alert-source-filter-tenant_rule']").click()
  await expect(page).toHaveURL(/source=tenant_rule/)

  await page.locator("[data-testid='alert-source-filter-system']").click()
  await expect(page).toHaveURL(/source=system/)

  // "All" clears the param.
  await page.locator("[data-testid='alert-source-filter-all']").click()
  await expect(page).not.toHaveURL(/source=/)
})

test("alerts page — ?rule= chip clears back to unfiltered view", async ({
  page,
}) => {
  await page.goto("/alerts?rule=rule-fired")
  await page.waitForLoadState("networkidle")

  const chip = page.locator("[data-testid='alert-rule-chip']")
  await expect(chip).toBeVisible()
  await expect(chip).toContainText("rule-fired")

  await page.locator("[data-testid='alert-rule-chip-clear']").click()
  await expect(chip).toHaveCount(0)
  await expect(page).not.toHaveURL(/rule=/)
})

test("rule detail — Firings section renders zero-state", async ({ page }) => {
  await page.goto("/alert-rules/rule-never")
  await page.waitForLoadState("networkidle")

  const panel = page.locator("[data-testid='rule-firings-panel']")
  await expect(panel).toBeVisible()
  await expect(
    page.locator("[data-testid='rule-firings-summary']"),
  ).toContainText("Never fired yet")
})

test("rule detail — Firings section renders populated state + recent list", async ({
  page,
}) => {
  await page.goto("/alert-rules/rule-fired")
  await page.waitForLoadState("networkidle")

  await expect(
    page.locator("[data-testid='rule-firings-summary']"),
  ).toContainText("Fired")
  await expect(
    page.locator("[data-testid='rule-firings-summary']"),
  ).toContainText("2 open")

  // Recent firings list + a row deep-linking into /alerts.
  const list = page.locator("[data-testid='rule-firings-list']")
  await expect(list).toBeVisible()
  await expect(
    page.locator("[data-testid='rule-firing-row-alrt_r25_1']"),
  ).toContainText("Tool deny surge on payments-agent")

  // "View all" link points at the scoped alerts view.
  await page.locator("[data-testid='rule-firings-view-all']").click()
  await page.waitForURL("**/alerts?rule=rule-fired")
})
