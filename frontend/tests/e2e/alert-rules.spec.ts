import { test, expect } from "@playwright/test"
import { mockApi, mockProjectShell, projectUrl } from "./helpers/api-mock"

/**
 * R25 Phase 5 — alert-rule builder e2e.
 *
 * (a) Author a rule via the structured builder → simulate → save →
 *     see it in the list.
 *
 * Selectors are all data-testid (a prior audit found stale text-based
 * selectors — testids only). Routes for the new /alert-rules surface are
 * registered AFTER mockApi() so they win over the generic alerts glob
 * mock (Playwright matches last-registered first).
 *
 * NOTE: written-not-run by design. The deployed backend is rebuilt from
 * this branch by the orchestrator; Playwright runs later.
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
  action: {
    alert_type: string
    severity: string
    title_template: string
    dedup_key_template: string
    suppress_system: boolean
  }
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockProjectShell(page)

  // In-memory rule store shared across the route handlers for this test.
  const rules: StoredRule[] = []

  await page.route(/\/api\/v1\/alert-rules\/[^/]+\/backtest$/, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        would_fire: true,
        would_fire_count: 3,
        observed: 120,
        sparkline: [
          { hour: "2026-05-16T00:00:00Z", value: 1 },
          { hour: "2026-05-16T01:00:00Z", value: 2 },
        ],
      }),
    })
  })

  await page.route(/\/api\/v1\/alert-rules\/[^/]+$/, (route) => {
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
    if (method === "DELETE") {
      const idx = rules.findIndex((r) => r.rule_id === id)
      if (idx >= 0) rules.splice(idx, 1)
      route.fulfill({ status: 204, body: "" })
      return
    }
    // GET single
    const found = rules.find((r) => r.rule_id === id)
    route.fulfill({
      status: found ? 200 : 404,
      contentType: "application/json",
      body: JSON.stringify(found ?? { error: "not found" }),
    })
  })

  // Registered AFTER the single-rule regex above so it wins for the
  // exact `/alert-rules/test` path — Playwright matches the
  // last-registered handler first, and `/[^/]+$/` would otherwise treat
  // "test" as a rule_id and 404 the simulate call.
  // Backend `/test` is a single-event dry-run: `{rule,event}` →
  // `{would_fire}` (no matched_count). The builder + live preview fan a
  // batch out client-side, so every call returns the same body.
  await page.route("**/api/v1/alert-rules/test", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ would_fire: true }),
    })
  })

  // Query-tolerant: the list endpoint is now paginated/searchable, so
  // the client appends `?limit=&offset=&sort_by=…`. A bare glob would
  // miss it (Playwright anchors globs to the full URL). Same regex the
  // firings / alerts-r25 specs already use. The mock returns the whole
  // in-memory array (the page renders one page of it) + a summary so the
  // stat band matches.
  await page.route(/\/api\/v1\/alert-rules(\?.*)?$/, (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ rules, total: rules.length }),
    })
  })

  // R25 — DSL catalog. Re-registered HERE (after the `/alert-rules/[^/]+$`
  // single-rule regex above) so the exact `/alert-rules/schema` path
  // resolves to the catalog and is NOT treated as a rule_id="schema"
  // 404. Same realistic shape as helpers/api-mock.ts.
  await page.route("**/api/v1/alert-rules/schema", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        event_types: [
          "tool_call",
          "mcp_tool_deny",
          "auth_failed",
          "policy_deny",
          "policy_allow",
          "login",
          "prompt",
          "mcp_session",
        ],
        fields: [
          {
            name: "event_type",
            type: "enum",
            label: "Event type",
            description: "The audit event type the rule matches on.",
            enum_values: [
              "tool_call",
              "mcp_tool_deny",
              "auth_failed",
              "policy_deny",
              "policy_allow",
              "login",
              "prompt",
              "mcp_session",
            ],
          },
          {
            name: "severity",
            type: "enum",
            label: "Severity",
            description: "Audit-event severity level.",
            enum_values: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
          },
          {
            name: "outcome",
            type: "enum",
            label: "Outcome",
            description:
              "Whether the governed action was allowed, denied, or errored.",
            enum_values: [
              "allow",
              "deny",
              "denied",
              "blocked",
              "error",
              "usage",
              "observed",
              "allowed",
            ],
          },
          {
            name: "risk_score",
            type: "number",
            label: "Risk score",
            description: "0.0–1.0",
          },
          {
            name: "agent_id",
            type: "id",
            label: "Agent ID",
            description: "The agent that produced the event.",
          },
          {
            name: "tenant_id",
            type: "id",
            label: "Tenant ID",
            description: "The tenant the event belongs to.",
          },
          {
            name: "user_id",
            type: "string",
            label: "User ID",
            description: "The end-user associated with the event, if any.",
          },
          {
            name: "tool",
            type: "string",
            label: "Tool",
            description: "The tool / MCP tool name involved in the event.",
          },
          {
            name: "resource",
            type: "string",
            label: "Resource",
            description: "The resource the action targeted.",
          },
        ],
        detail_prefix: "detail.",
        ops: [
          { value: "eq", label: "is" },
          { value: "neq", label: "is not" },
          { value: "in", label: "is any of" },
          { value: "not_in", label: "is none of" },
          { value: "contains", label: "contains" },
          { value: "regex", label: "matches regex" },
          { value: "gt", label: "greater than" },
          { value: "gte", label: "greater than or equal" },
          { value: "lt", label: "less than" },
          { value: "lte", label: "less than or equal" },
        ],
        metrics: [
          { value: "count", label: "Count of events", needs_arg: false },
          {
            value: "distinct_count",
            label: "Distinct count of a field",
            needs_arg: true,
            arg_label: "Field to count unique values of",
          },
          { value: "avg_risk", label: "Average risk score", needs_arg: false },
          { value: "deny_rate", label: "Deny rate (%)", needs_arg: false },
          {
            value: "p_risk",
            label: "Risk percentile",
            needs_arg: true,
            arg_label: "Percentile 0–1 (e.g. 0.95)",
          },
        ],
        planes: [
          { value: "auto", label: "Automatic (recommended)" },
          { value: "streaming", label: "Real-time streaming" },
          { value: "scheduled", label: "Scheduled query" },
        ],
        detail_keys: {
          llm_prompt_observed: [
            {
              path: "detail.messages",
              label: "Prompt messages",
              type: "text",
              desc: "Truncated prompt text (SDK llm_prompt_observed only).",
            },
            {
              path: "detail.model",
              label: "Model",
              type: "string",
              desc: "Requested model id.",
            },
          ],
          tool_call: [
            {
              path: "detail.tool_name",
              label: "Tool name",
              type: "string",
              desc: "Invoked tool name.",
            },
          ],
          mcp_tool_deny: [
            {
              path: "detail.reason",
              label: "Deny reason",
              type: "text",
              desc: "Why the MCP tool call was denied.",
            },
          ],
        },
      }),
    })
  })

  // R25 — single server-authoritative live-preview call. Registered
  // LAST so it wins over the `/alert-rules/[^/]+$` single-rule regex
  // above for the exact `/alert-rules/preview` path (last-registered
  // wins). Returns a realistic {matched,total,window,samples}.
  await page.route("**/api/v1/alert-rules/preview", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        matched: 4,
        total: 7,
        window: {
          from: "2026-05-16T00:00:00Z",
          to: "2026-05-16T01:00:00Z",
        },
        samples: [
          {
            event_id: "ev-prev-1",
            ts: "2026-05-16T00:30:00Z",
            event_type: "tool_call",
            agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            tool: "bash",
            outcome: "deny",
            resource: null,
          },
        ],
      }),
    })
  })
})

test("alert-rules — author via builder, simulate, save, appears in list", async ({
  page,
}) => {
  await page.goto(projectUrl("/alert-rules"))
  await page.waitForLoadState("networkidle")

  // Empty state → create
  await expect(page.locator("h1")).toContainText("Alert Rules")
  await page.locator("[data-testid='new-rule-btn']").click()
  await page.waitForLoadState("networkidle")

  // Fill the structured builder.
  await page.locator("[data-testid='rule-name-input']").fill("tool deny surge")
  await page
    .locator("[data-testid='predicate-field-0']")
    .fill("event_type")
  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")
  await page
    .locator("[data-testid='rule-threshold-input']")
    .fill("3")

  // Simulate.
  await page.locator("[data-testid='rule-simulate-btn']").click()
  await expect(
    page.locator("[data-testid='rule-sim-result']"),
  ).toContainText("WOULD FIRE", { timeout: 5000 })

  // Save → redirected to list, rule visible.
  await page.locator("[data-testid='rule-save-btn']").click()
  await page.waitForURL("**/alert-rules")
  await expect(
    page.locator("[data-testid='alert-rules-table']"),
  ).toContainText("tool deny surge")
})

test("alert-rules — structured rule round-trips: save then re-open loads the structured form (not raw/error)", async ({
  page,
}) => {
  // Author via the structured builder.
  await page.goto(projectUrl("/alert-rules/new"))
  await page.waitForLoadState("networkidle")
  await page
    .locator("[data-testid='rule-name-input']")
    .fill("round trip rule")
  await page.locator("[data-testid='predicate-field-0']").fill("event_type")
  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")
  await page.locator("[data-testid='rule-save-btn']").click()
  await page.waitForURL("**/alert-rules")
  await expect(
    page.locator("[data-testid='alert-rules-table']"),
  ).toContainText("round trip rule")

  // Re-open the persisted rule via its row's name link.
  const editLink = page.locator("[data-testid^='rule-link-']").first()
  await editLink.click()
  await page.waitForLoadState("networkidle")

  // It must open in the STRUCTURED form: the predicate row is present
  // with the saved field/value, and the raw-JSON editor is NOT shown
  // (the {leaf:…} contract no longer forces raw mode).
  await expect(
    page.locator("[data-testid='predicate-row-0']"),
  ).toBeVisible()
  await expect(
    page.locator("[data-testid='predicate-field-0']"),
  ).toHaveValue("event_type")
  await expect(
    page.locator("[data-testid='predicate-value-0']"),
  ).toHaveValue("tool_call")
  await expect(
    page.locator("[data-testid='rule-raw-json']"),
  ).toHaveCount(0)

  // Toggle to advanced: the JSON must carry the externally-tagged
  // {leaf:…} shape the backend serializes.
  await page.locator("[data-testid='rule-advanced-toggle']").click()
  const raw = page.locator("[data-testid='rule-raw-json']")
  await expect(raw).toBeVisible()
  const rawText = await raw.inputValue()
  const parsed = JSON.parse(rawText)
  expect(parsed.match_predicate).toEqual({
    leaf: { field: "event_type", op: "eq", value: "tool_call" },
  })
})

test("alert-rules — delete confirmation removes the row", async ({ page }) => {
  // Seed one rule by authoring it first.
  await page.goto(projectUrl("/alert-rules/new"))
  await page.waitForLoadState("networkidle")
  await page.locator("[data-testid='rule-name-input']").fill("to be deleted")
  await page.locator("[data-testid='predicate-value-0']").fill("login")
  await page.locator("[data-testid='rule-save-btn']").click()
  await page.waitForURL("**/alert-rules")

  await expect(
    page.locator("[data-testid='alert-rules-table']"),
  ).toContainText("to be deleted")
  const ruleRow = page.locator("[data-testid^='rule-row-']")
  await expect(ruleRow).toHaveCount(1)

  // Open the delete dialog and confirm.
  await page
    .locator("[data-testid^='rule-delete-']")
    .first()
    .click()
  await expect(
    page.locator("[data-testid='delete-rule-dialog']"),
  ).toBeVisible()
  await page.locator("[data-testid='confirm-delete-rule']").click()

  // The row is gone. Deleting the last rule removes the table entirely
  // and the empty state renders — so assert on the row + empty state,
  // not on the (now-detached) table element.
  await expect(ruleRow).toHaveCount(0)
  await expect(page.getByText("No custom alert rules yet.")).toBeVisible()
})

test("alert-rules — live preview renders server-authoritative matched/total (single call)", async ({
  page,
}) => {
  await page.goto(projectUrl("/alert-rules/new"))
  await page.waitForLoadState("networkidle")

  // A valid draft drives the single preview call. The panel must show
  // the server's authoritative count — not a client-fanned guess.
  await page.locator("[data-testid='rule-name-input']").fill("preview rule")
  await page.locator("[data-testid='predicate-field-0']").fill("event_type")
  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")

  await expect(
    page.locator("[data-testid='rule-log-preview-count']"),
  ).toContainText("4 of 7 recent events match", { timeout: 5000 })
  // A sample row from `samples[]` deep-links into /audit.
  await expect(
    page.locator("[data-testid='rule-log-preview-sample-ev-prev-1']"),
  ).toHaveAttribute("href", /\/audit\?.*from=/)
})

test("alert-rules — live preview shows an honest error state on a 500 (never a silent zero count)", async ({
  page,
}) => {
  // Override the preview route with a 500 — registered after the
  // beforeEach handlers so it wins (last-registered).
  await page.route("**/api/v1/alert-rules/preview", (route) => {
    route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({ error: "audit store unavailable" }),
    })
  })

  await page.goto(projectUrl("/alert-rules/new"))
  await page.waitForLoadState("networkidle")
  await page.locator("[data-testid='rule-name-input']").fill("err rule")
  await page.locator("[data-testid='predicate-field-0']").fill("event_type")
  await page.locator("[data-testid='predicate-value-0']").fill("tool_call")

  // The exact regression the old fan-out hack caused: a backend
  // failure must surface as an error, NOT a zero/partial match count.
  await expect(
    page.locator("[data-testid='rule-log-preview-error']"),
  ).toContainText("Couldn't evaluate against recent logs", {
    timeout: 5000,
  })
  await expect(
    page.locator("[data-testid='rule-log-preview-count']"),
  ).toHaveCount(0)
})
