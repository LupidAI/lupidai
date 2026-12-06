import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * R25 — custom-rule alert UX (categorization + DETAIL + RAW + Actions).
 *
 * Covers the three operator-facing problems fixed in this round:
 *  1. A `tenant_rule`-sourced alert is classified under the first-class
 *     CUSTOM vector (NOT Policy enforcement) and the per-row type tag
 *     reads `RULE` (not the alert_type-derived "MCPD"/etc code).
 *  2. The DETAIL tab renders the Rule section (name link, human-readable
 *     predicate, metric/window/threshold) + the Contributing-events list
 *     with the backend's verbatim approximate note.
 *  3. The RAW tab is a structured view with an Occurrences(N) section
 *     listing every evidence event as JSON; Actions shows "Edit source
 *     rule" instead of "Create rule from this alert".
 *
 * Selectors are data-testid only. Routes for /alert-rules,
 * /alert-rules/<id>, /alert-rules/<id>/evidence and /alerts are
 * registered AFTER mockApi() so they win over the generic globs
 * (Playwright matches last-registered-first). The evidence regex is
 * registered last so it beats the single-rule regex.
 *
 * NOTE: written-not-run by design — the deployed stack is rebuilt from
 * this branch by the orchestrator; Playwright runs later.
 */

const RULE = {
  rule_id: "rule-mcp-deny",
  name: "MCP deny spike",
  enabled: true,
  match_predicate: {
    all_of: [
      { leaf: { field: "event_type", op: "eq", value: "tool_call" } },
      { leaf: { field: "tool", op: "regex", value: "(bash|sh)" } },
    ],
  },
  metric: "count",
  metric_arg: null,
  group_by: null,
  window_secs: 300,
  threshold: 5,
  plane: "streaming",
  schedule_secs: null,
  action: {
    alert_type: "mcp_deny_spike",
    severity: "critical",
    title_template: "MCP deny spike",
    dedup_key_template: "{agent_id}",
    suppress_system: false,
  },
  created_at: "2026-05-10T00:00:00Z",
  updated_at: "2026-05-10T00:00:00Z",
  firings: { count: 1, total_occurrences: 7, last_fired_at: "2026-05-16T00:00:00Z", open_count: 1 },
}

const FROM = new Date(Date.now() - 10 * 60_000).toISOString()
const TO = new Date(Date.now() - 60_000).toISOString()

// dedup_key is the Signature-Wall grouping key (page.tsx `signatureKey`
// prefers it over the alert_type|agent|title fallback). It's also the
// `data-signature-key` on the clickable <li> the drawer opens from —
// the spec targets that attribute so the interaction matches the real
// UI (the Alerts page renders the Signature Wall, not bare alert rows).
const RULE_DEDUP_KEY = "rule-mcp-deny:agt_payments_1"

const RULE_ALERT = {
  alert_id: "alrt_r25_custom",
  agent_id: "agt_payments_1",
  alert_type: "mcp_deny_spike",
  severity: "critical" as const,
  title: "MCP deny spike on payments-agent",
  detail: { source: "tenant_rule", rule_id: "rule-mcp-deny", occurrence_count: 7 },
  ts: TO,
  first_seen_at: FROM,
  last_seen_at: TO,
  occurrence_count: 7,
  status: "open" as const,
  dedup_key: RULE_DEDUP_KEY,
  acked: false,
}

// The Signature Wall renders one <li role="button" data-signature-key>
// per dedup group; clicking it opens the detail drawer. This is the
// real interaction (there is no per-alert `alert-row-*` testid in the
// shipped Alerts page — it aggregates into signatures).
const ROW = `[data-signature-key="${RULE_DEDUP_KEY}"]`

const EVIDENCE_NOTE =
  "approximate — engine's occurrence_count is authoritative"

const EVIDENCE = {
  approximate: true,
  note: EVIDENCE_NOTE,
  window: { from: FROM, to: TO },
  rule_id: "rule-mcp-deny",
  count_returned: 3,
  events: [
    {
      event_id: "ev_1",
      ts: FROM,
      event_type: "tool_call",
      agent_id: "agt_payments_1",
      tool: "bash",
      outcome: "deny",
      resource: "/etc/passwd",
      detail: { reason: "policy" },
    },
    {
      event_id: "ev_2",
      ts: new Date(Date.now() - 5 * 60_000).toISOString(),
      event_type: "tool_call",
      agent_id: "agt_payments_1",
      tool: "sh",
      outcome: "deny",
      resource: "/tmp/x",
      detail: null,
    },
    {
      event_id: "ev_3",
      ts: TO,
      event_type: "tool_call",
      agent_id: "agt_payments_1",
      tool: "bash",
      outcome: "deny",
      resource: null,
      detail: { reason: "policy" },
    },
  ],
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)

  // Evidence — registered LAST so it beats the single-rule regex below
  // (Playwright last-registered-wins). Query-tolerant (?from=&to=&limit=).
  await page.route(
    /\/api\/v1\/alert-rules\/[^/]+\/evidence(\?.*)?$/,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(EVIDENCE),
      })
    },
  )

  // Single rule GET — query-tolerant, but NOT /evidence (handled above).
  await page.route(/\/api\/v1\/alert-rules\/[^/]+(\?.*)?$/, (route) => {
    if (route.request().url().includes("/evidence")) {
      route.fallback()
      return
    }
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(RULE),
    })
  })

  // List route — regex so it also matches a trailing query string.
  await page.route(/\/api\/v1\/alert-rules(\?.*)?$/, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ rules: [RULE], total: 1 }),
    })
  })

  // Alerts list — return the one rule-sourced alert. Registered after
  // mockApi's generic alerts glob.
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
      body: JSON.stringify({
        alerts: [RULE_ALERT],
        total: 1,
        unacked_count: 1,
      }),
    })
  })

  // R25 — the rule-edit screen's builder makes ONE POST
  // /alert-rules/preview. Registered LAST so it wins over the
  // `/alert-rules/[^/]+` single-rule regex above (last-registered).
  await page.route("**/api/v1/alert-rules/preview", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        matched: 0,
        total: 0,
        window: null,
        samples: [],
      }),
    })
  })
})

test("a tenant_rule alert classifies under the CUSTOM vector and the row tag reads RULE", async ({
  page,
}) => {
  await page.goto("/alerts")
  await page.waitForLoadState("networkidle")

  // The CUSTOM vector tile exists (first-class, not POLICY).
  await expect(
    page.locator("[data-testid='vector-tile-CUSTOM']"),
  ).toBeVisible()

  // The misleading alert_type-derived code "MCPD" is never surfaced for
  // a rule-sourced alert (the whole point of the RULE re-tag).
  await expect(page.locator("text=MCPD")).toHaveCount(0)

  // Opening the signature row surfaces the type tag in the drawer
  // header: it reads RULE, not the alert_type code "MCPD"/POLICY.
  await page.locator(ROW).click()
  const ruleTag = page.locator("[data-testid='alert-type-rule']").first()
  await expect(ruleTag).toBeVisible()
  await expect(ruleTag).toHaveText("RULE")

  // The source still links to the originating rule (complementary
  // axis): the DETAIL Rule section name-link deep-links to it.
  await expect(
    page.locator("[data-testid='rule-section-name-link']"),
  ).toHaveAttribute("href", "/alert-rules/rule-mcp-deny")
})

test("DETAIL tab shows the Rule section + Contributing-events with the approximate note", async ({
  page,
}) => {
  await page.goto("/alerts")
  await page.waitForLoadState("networkidle")

  await page.locator(ROW).click()

  // Rule section: name link, predicate, metric/window/threshold.
  const ruleSection = page.locator("[data-testid='rule-section']")
  await expect(ruleSection).toBeVisible()

  const nameLink = page.locator("[data-testid='rule-section-name-link']")
  await expect(nameLink).toContainText("MCP deny spike")
  await expect(nameLink).toHaveAttribute("href", "/alert-rules/rule-mcp-deny")

  // Predicate is rendered human-readably (all_of → AND, regex → ~).
  const predicate = page.locator("[data-testid='rule-section-predicate']")
  await expect(predicate).toContainText("event_type = tool_call")
  await expect(predicate).toContainText("AND")
  await expect(predicate).toContainText("tool ~ (bash|sh)")

  await expect(
    page.locator("[data-testid='rule-section-metrics']"),
  ).toContainText("threshold 5")

  // Contributing events list + verbatim approximate note.
  await expect(
    page.locator("[data-testid='contributing-events-table']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='contributing-event-link']"),
  ).toHaveCount(3)
  await expect(
    page.locator("[data-testid='contributing-events-note']"),
  ).toContainText(EVIDENCE_NOTE)

  // Deep-link uses the audit query-param contract (agent + from + to).
  await expect(
    page.locator("[data-testid='contributing-event-link']").first(),
  ).toHaveAttribute("href", /\/audit\?agent=agt_payments_1&from=.+&to=.+/)
})

test("RAW tab shows the structured Occurrences(N) section and a View rule link", async ({
  page,
}) => {
  await page.goto("/alerts")
  await page.waitForLoadState("networkidle")

  await page.locator(ROW).click()
  await page.locator("#alert-tab-raw").click()

  await expect(page.locator("[data-testid='raw-alert-section']")).toBeVisible()
  await expect(page.locator("[data-testid='raw-detail-section']")).toBeVisible()

  const occ = page.locator("[data-testid='raw-occurrences-section']")
  await expect(occ).toBeVisible()
  // Header reflects count_returned; the 3 events are all in the JSON.
  await expect(occ).toContainText("Occurrences (3)")
  await expect(occ).toContainText("ev_1")
  await expect(occ).toContainText("ev_2")
  await expect(occ).toContainText("ev_3")
  await expect(
    page.locator("[data-testid='raw-occurrences-note']"),
  ).toContainText(EVIDENCE_NOTE)

  await expect(
    page.locator("[data-testid='raw-view-rule-link']"),
  ).toHaveAttribute("href", "/alert-rules/rule-mcp-deny")
})

test("Actions tab shows 'Edit source rule' (not 'Create rule from this alert')", async ({
  page,
}) => {
  await page.goto("/alerts")
  await page.waitForLoadState("networkidle")

  await page.locator(ROW).click()
  await page.locator("#alert-tab-actions").click()

  const editLink = page.locator("[data-testid='edit-source-rule']")
  await expect(editLink).toBeVisible()
  await expect(editLink).toContainText("Edit source rule")
  await expect(editLink).toHaveAttribute("href", "/alert-rules/rule-mcp-deny")

  // The create-rule footgun affordance is gone for rule-sourced alerts.
  await expect(
    page.locator("[data-testid='create-rule-from-alert']"),
  ).toHaveCount(0)
})
