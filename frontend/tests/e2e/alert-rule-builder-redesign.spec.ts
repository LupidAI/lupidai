import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * R25 — redesigned professional rule builder.
 *
 * Covers the comprehension-impact features: schema-driven field
 * combobox, type-aware enum value dropdown, the live plain-language
 * summary, default-collapsed Advanced settings, a template card
 * prefill, and a NESTED group (ALL containing an ANY + a NOT) that
 * round-trips losslessly into the structured tree on re-open (not raw
 * mode, not an error).
 *
 * Selectors are all data-testid. Written-not-run by design (the
 * orchestrator rebuilds + runs Playwright after redeploy).
 */

interface StoredRule {
  rule_id: string
  name: string
  enabled: boolean
  match_predicate: unknown
  metric: string
  metric_arg: string | null
  group_by: string | null
  window_secs: number
  threshold: number
  plane: string
  schedule_secs: number | null
  action: Record<string, unknown>
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)

  const rules: StoredRule[] = []

  // Single-rule route. The `(?!schema|preview|test)` negative-lookahead
  // is load-bearing: `[^/]+$` alone also swallows `/alert-rules/schema`
  // (+ `/preview`, `/test`), shadowing mockApi's authoritative handlers
  // (Playwright matches last-registered first; this regex is registered
  // after mockApi). Without the exclusion the schema query 404s, the
  // field combobox renders zero options, and every "select a field"
  // assertion below fails. The exclusion restores the documented
  // contract (mockApi schema/preview win) without touching assertions.
  await page.route(/\/api\/v1\/alert-rules\/(?!schema|preview|test)[^/]+$/, (route) => {
    const method = route.request().method()
    const url = new URL(route.request().url())
    const id = decodeURIComponent(url.pathname.split("/").pop() ?? "")
    if (method === "PUT") {
      const body = JSON.parse(
        route.request().postData() ?? "{}",
      ) as Omit<StoredRule, "rule_id">
      const stored: StoredRule = { rule_id: id, ...body }
      const idx = rules.findIndex((r) => r.rule_id === id)
      if (idx >= 0) rules[idx] = stored
      else rules.push(stored)
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(stored),
      })
      return
    }
    const found = rules.find((r) => r.rule_id === id)
    route.fulfill({
      status: found ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(found ?? { error: "not found" }),
    })
  })

  // Query-tolerant: the list endpoint is now paginated/searchable so the
  // client appends a query string. Same regex firings/alerts-r25 use.
  await page.route(/\/api\/v1\/alert-rules(\?.*)?$/, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ rules, total: rules.length }),
    })
  })

  // mockApi() already stubs /alert-rules/schema and /alert-rules/preview;
  // re-register them AFTER the single-rule regex so the exact paths win.
  await page.route("**/api/v1/alert-rules/test", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ would_fire: true }),
    })
  })
})

test("rule builder — field combobox lists schema fields by label; selecting event_type then op shows the event-type value dropdown", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  // Open the field picker and confirm it lists human labels + the
  // event-type option from the schema.
  await page.locator("[data-testid='predicate-field-picker-0']").click()
  await expect(
    page.locator("[data-testid='predicate-field-list-0']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='predicate-field-option-0-event_type']"),
  ).toContainText("Event type")
  await page
    .locator("[data-testid='predicate-field-option-0-severity']")
    .scrollIntoViewIfNeeded()
  await expect(
    page.locator("[data-testid='predicate-field-option-0-severity']"),
  ).toContainText("Severity")

  await page
    .locator("[data-testid='predicate-field-option-0-event_type']")
    .click()

  // With event_type + the default `is` op, the value editor is the
  // searchable enum dropdown sourced from schema.event_types.
  await page.locator("[data-testid='predicate-value-picker-0']").click()
  await expect(
    page.locator("[data-testid='predicate-value-options-0']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='predicate-value-option-0-tool_call']"),
  ).toBeVisible()
  await page
    .locator("[data-testid='predicate-value-option-0-tool_call']")
    .click()
  await expect(
    page.locator("[data-testid='predicate-value-0']"),
  ).toHaveValue("tool_call")
})

test("rule builder — live summary renders plain English; Advanced section is collapsed by default", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")
  await page.locator("[data-testid='rule-threshold-input']").fill("3")

  const summary = page.locator("[data-testid='rule-summary']")
  await expect(summary).toContainText("Alert (")
  await expect(summary).toContainText("Count of events")
  await expect(summary).toContainText("Event type")
  await expect(summary).toContainText("tool_call")
  await expect(summary).toContainText("≥ 3")

  // Advanced settings disclosure exists but its body is collapsed.
  await expect(
    page.locator("[data-testid='rule-advanced-section']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='rule-advanced-section-body']"),
  ).toHaveCount(0)
  await page.locator("[data-testid='rule-advanced-section']").click()
  await expect(
    page.locator("[data-testid='rule-advanced-section-body']"),
  ).toBeVisible()
})

test("rule builder — a template card prefills the whole form", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  await expect(
    page.locator("[data-testid='rule-templates']"),
  ).toBeVisible()
  // R25 numeric-ops follow-up replaced the template set; "Tool failure
  // spike" is the deterministic count≥5 prefill (event_type in [...] AND
  // outcome in [...]). Asserts a template still prefills the whole form.
  await page.locator("[data-testid='rule-template-tool-failure-spike']").click()

  await expect(
    page.locator("[data-testid='rule-name-input']"),
  ).toHaveValue("Tool failure spike")
  // Root combinator becomes ALL (event_type in […] AND outcome in […]).
  await expect(
    page.locator("[data-testid='predicate-combinator-root']"),
  ).toContainText("ALL")
  await expect(
    page.locator("[data-testid='rule-threshold-input']"),
  ).toHaveValue("5")
})

test("rule builder — nested group (ALL containing an ANY + a NOT) round-trips into the structured tree on re-open", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  await page.locator("[data-testid='rule-name-input']").fill("nested rule")

  // Root condition 0: event_type is tool_call.
  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")

  // Add a nested group under the root (combinator defaults to ANY).
  await page.locator("[data-testid='predicate-add-group']").click()
  // The nested group is child index 1 of root → path "1".
  await expect(
    page.locator("[data-testid='predicate-group-1']"),
  ).toBeVisible()
  // Negate the nested group (the NOT).
  await page.locator("[data-testid='predicate-not-1']").click()
  // Set the nested group's first condition (path "1-0").
  await page
    .locator("[data-testid='predicate-field-1-0']")
    .fill("outcome")
  await page.locator("[data-testid='predicate-value-1-0']").fill("deny")

  // Save → list.
  await page.locator("[data-testid='rule-save-btn']").click()
  await page.waitForURL("**/alert-rules")
  await expect(
    page.locator("[data-testid='alert-rules-table']"),
  ).toContainText("nested rule")

  // Re-open via the row's name link — must land in the STRUCTURED tree
  // (predicateToTree is lossless), NOT raw mode, NOT an error.
  await page.locator("[data-testid^='rule-link-']").first().click()
  await page.waitForLoadState("networkidle")

  await expect(
    page.locator("[data-testid='predicate-row-0']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='predicate-value-0']"),
  ).toHaveValue("tool_call")
  // The negated nested group survives the round-trip.
  await expect(
    page.locator("[data-testid='predicate-group-1']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='predicate-not-1']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='predicate-value-1-0']"),
  ).toHaveValue("deny")
  // Raw editor is NOT shown — structured mode handled the nesting.
  await expect(
    page.locator("[data-testid='rule-raw-json']"),
  ).toHaveCount(0)
})
