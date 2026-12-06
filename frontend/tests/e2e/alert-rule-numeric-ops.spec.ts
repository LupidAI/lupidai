import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * R25 numeric-ops follow-up — the new backend granularity surfaced in
 * the rule builder:
 *   (a) selecting a numeric op (`gt`) shows a numeric value input and
 *       the live summary renders "> 0.8"; save → reopen round-trips the
 *       `gt` leaf into the STRUCTURED tree (not raw mode).
 *   (b) the "High-risk events" template prefills a valid
 *       `risk_score gt 0.8` rule.
 *   (c) `event_type eq A` then a second `event_type eq B` in the same
 *       group shows the inline contradictory-predicate warning.
 *   (d) the "Prompt contains keyword" template prefills
 *       `detail.messages contains`.
 *
 * All selectors are data-testid (or role for the shadcn Select popover).
 * Written-not-run by design — the orchestrator rebuilds + runs
 * Playwright against the redeployed stack.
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

  // `(?!schema|preview|test)` is load-bearing — see the matching note in
  // alert-rule-builder-redesign.spec.ts. `[^/]+$` alone shadows
  // mockApi's `/alert-rules/schema` + `/preview`, so the op dropdown and
  // numeric value editor never get a real schema and the test hangs.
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

  await page.route("**/api/v1/alert-rules/test", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ would_fire: true }),
    })
  })
})

test("numeric op `gt` → numeric input + summary renders > 0.8; round-trips structured on re-open", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  await page.locator("[data-testid='rule-name-input']").fill("hi-risk gt")

  // Field → risk_score (free-text the field input; combobox accepts it).
  await page.locator("[data-testid='predicate-field-0']").fill("risk_score")

  // Open the op select and pick "greater than" (the schema label for gt).
  await page.locator("[data-testid='predicate-op-0']").click()
  await page.getByRole("option", { name: "greater than", exact: true }).click()

  // The value editor is the plain numeric input (not the enum dropdown).
  const valueInput = page.locator("[data-testid='predicate-value-0']")
  await expect(valueInput).toBeVisible()
  await expect(valueInput).toHaveAttribute("inputmode", "decimal")
  await valueInput.fill("0.8")

  // Live summary renders the numeric symbol + value.
  const summary = page.locator("[data-testid='rule-summary']")
  await expect(summary).toContainText("> 0.8")

  // Save → list → reopen: the `gt` leaf must hydrate into the STRUCTURED
  // tree (predicateToTree/treeToPredicate are op-agnostic), not raw.
  await page.locator("[data-testid='rule-save-btn']").click()
  await page.waitForURL("**/alert-rules")
  await expect(
    page.locator("[data-testid='alert-rules-table']"),
  ).toContainText("hi-risk gt")

  await page.locator("[data-testid^='rule-link-']").first().click()
  await page.waitForLoadState("networkidle")

  await expect(page.locator("[data-testid='predicate-row-0']")).toBeVisible()
  await expect(page.locator("[data-testid='predicate-field-0']")).toHaveValue(
    "risk_score",
  )
  await expect(page.locator("[data-testid='predicate-value-0']")).toHaveValue(
    "0.8",
  )
  await expect(
    page.locator("[data-testid='rule-summary']"),
  ).toContainText("> 0.8")
  // Structured mode handled it — the raw editor is not shown.
  await expect(page.locator("[data-testid='rule-raw-json']")).toHaveCount(0)
})

test("\"High-risk events\" template prefills a valid risk_score gt 0.8 rule", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  await page.locator("[data-testid='rule-template-high-risk-events']").click()

  await expect(
    page.locator("[data-testid='rule-name-input']"),
  ).toHaveValue("High-risk events")
  await expect(
    page.locator("[data-testid='predicate-field-0']"),
  ).toHaveValue("risk_score")
  await expect(
    page.locator("[data-testid='predicate-value-0']"),
  ).toHaveValue("0.8")
  await expect(
    page.locator("[data-testid='rule-summary']"),
  ).toContainText("> 0.8")
  // No inline numeric error — 0.8 is a finite number.
  await expect(
    page.locator("[data-testid='predicate-num-error-0']"),
  ).toHaveCount(0)

  // It saves (backend mock 200) without a client-side validation block.
  await page.locator("[data-testid='rule-save-btn']").click()
  await page.waitForURL("**/alert-rules")
  await expect(
    page.locator("[data-testid='alert-rules-table']"),
  ).toContainText("High-risk events")
})

test("two event_type eq leaves in one group → inline contradictory warning", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  // Root condition 0: event_type eq tool_call (default field/op).
  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")

  // Add a second condition in the same (root) group.
  await page.locator("[data-testid='predicate-add-row']").click()
  // The root combinator defaults to ALL — leave it.
  await page.locator("[data-testid='predicate-value-1']").fill("mcp_tool_deny")

  // Both rows now flag the contradictory-predicate warning.
  await expect(
    page.locator("[data-testid='predicate-semantic-0-0']"),
  ).toContainText("can never both match")
  await expect(
    page.locator("[data-testid='predicate-semantic-1-0']"),
  ).toContainText("is any of")
})

test("\"Prompt contains keyword\" template prefills detail.messages contains", async ({
  page,
}) => {
  await page.goto("/alert-rules/new")
  await page.waitForLoadState("networkidle")

  await page
    .locator("[data-testid='rule-template-prompt-contains-keyword']")
    .click()

  await expect(
    page.locator("[data-testid='rule-name-input']"),
  ).toHaveValue("Prompt contains keyword")
  // Root is an ALL group: event_type eq llm_prompt_observed (row 0) AND
  // detail.messages contains <keyword> (row 1).
  await expect(
    page.locator("[data-testid='predicate-value-0']"),
  ).toHaveValue("llm_prompt_observed")
  await expect(
    page.locator("[data-testid='predicate-field-1']"),
  ).toHaveValue("detail.messages")
  await expect(
    page.locator("[data-testid='predicate-value-1']"),
  ).toHaveValue("<keyword>")
  // Summary describes the contains clause in plain English.
  await expect(
    page.locator("[data-testid='rule-summary']"),
  ).toContainText("contains")
})
