/**
 * S1-FE-CUSTOMERS-TAB — RBAC + multi-archetype + edge-case matrix.
 *
 * Verifies that the Customers tab + drilldown respect Lupid's role /
 * effective-actions model and behave correctly across the documented
 * archetypes (SaaS-copilot `account_id`, Notion `workspace_id`, Shopify
 * `store_id`). Complements `identity-schema-customers.spec.ts` (which
 * covers the admin happy path) — this file pins the deny paths and the
 * "general feature, not single-customer-specific" claim.
 *
 * Mocking strategy mirrors `rbac.spec.ts`: route `/api/v1/me/effective-actions`
 * per scenario so the in-page `useEffectiveActions({ kind: "project", … })`
 * hook resolves a controlled action set. The Customers tab gates on
 * `ProjectScopesRead`; we toggle that one bit and assert the visibility
 * delta.
 */
import { test, expect, type Page } from "@playwright/test"

import { ALL_ACTIONS } from "@/lib/actions"

import {
  mockApi,
  mockAuthAsAdmin,
  mockAuthAsViewer,
  mockAuthAsOperator,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const MOCK_AGENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

// ── Effective-actions override ──────────────────────────────────────────────

/**
 * Override the default `mockApi` effective-actions mock with a precise
 * action set. Routes registered AFTER `mockApi(page)` take precedence
 * (Playwright matches in reverse registration order), same pattern
 * `rbac.spec.ts` uses to assert RBAC denials.
 *
 * Convention: callers pass `denyActions: ["ProjectScopesRead", …]` to
 * exclude specific actions from the otherwise-full grant. Defaulting to
 * the full ALL_ACTIONS set keeps the dashboard layout, sidebar, and
 * sibling tabs rendering normally so we can isolate the assertion to
 * the action under test.
 */
async function mockEffectiveActionsExcept(
  page: Page,
  denyActions: string[] = [],
  role = "ProjectAdmin",
) {
  const denySet = new Set(denyActions)
  const granted = ALL_ACTIONS.filter((a) => !denySet.has(a))
  await page.route("**/api/v1/me/effective-actions**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tenant_id: "00000000-0000-0000-0000-000000000001",
        actions: granted,
        role,
        expires_at: null,
        computed_at: new Date().toISOString(),
      }),
    })
  })
}

/**
 * The noun the drilldown's locked chip uses for a scoping dimension when no
 * identity-model label is set (`customerDimensionLabel`: strip `dim_` and a
 * trailing `_id`, sentence-case). Kept inline so this spec doesn't import a
 * client component.
 */
function chipLabelFor(dimension: string): string {
  const stem = dimension.replace(/^dim_/, "").replace(/(?:[_\s.-]+id|Id|ID)$/, "")
  const words = stem.replace(/[_\-.]+/g, " ").trim().toLowerCase()
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : "Customer"
}

// ── Schema + scopes mock for different archetypes ───────────────────────────

interface ArchetypeFixture {
  scopingDimension: string
  scopeValues: Array<{
    value: string
    displayName?: string
    eventCount: number
  }>
}

async function mockSchemaAndScopes(page: Page, fixture: ArchetypeFixture) {
  await page.route(
    `**/api/v1/agents/${MOCK_AGENT_ID}/schema**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          tenant_id: "00000000-0000-0000-0000-000000000001",
          agent_id: MOCK_AGENT_ID,
          version: 1,
          scoping_dimension: fixture.scopingDimension,
          definition: {
            version: 1,
            scoping_dimension: fixture.scopingDimension,
            dimensions: [
              {
                name: fixture.scopingDimension,
                source: { kind: "context", path: fixture.scopingDimension },
                scoping: true,
                pii: "none",
                when_missing: "null",
              },
            ],
            enrichments: {},
          },
          created_at: "2026-01-01T00:00:00Z",
          applied_at: "2026-01-01T00:00:00Z",
          retired_at: null,
        }),
      })
    },
  )

  await page.route(
    `**/api/v1/agents/${MOCK_AGENT_ID}/scopes**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          entries: fixture.scopeValues.map((sv) => ({
            value: sv.value,
            first_seen_at: "2026-05-01T00:00:00Z",
            last_seen_at: "2026-06-01T00:00:00Z",
            event_count: sv.eventCount,
            metadata: sv.displayName
              ? { display_name: sv.displayName }
              : {},
            archived_at: null,
          })),
        }),
      })
    },
  )
}

// ─────────────────────────────────────────────────────────────────────────────
// RBAC matrix
// ─────────────────────────────────────────────────────────────────────────────

test.describe("RBAC — Customers tab visibility gates on ProjectScopesRead", () => {
  test("Admin WITH ProjectScopesRead → tab visible", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockEffectiveActionsExcept(page, [], "ProjectAdmin")
    await mockProjectShell(page)
    await mockSchemaAndScopes(page, {
      scopingDimension: "account_id",
      scopeValues: [{ value: "acme_corp", eventCount: 10 }],
    })

    await page.goto(projectUrl("/agent"))
    await expect(
      page.getByRole("tab", { name: "Customers" }),
    ).toBeVisible({ timeout: 15_000 })
  })

  test("Operator WITHOUT ProjectScopesRead → tab hidden even with schema declared", async ({
    page,
  }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    // Operator with audit read but NOT scopes read — should NOT see tab.
    // Grant everything EXCEPT ProjectScopesRead → the rest of the page
    // renders normally, only the Customers tab should hide.
    await mockEffectiveActionsExcept(
      page,
      ["ProjectScopesRead"],
      "ProjectOperator",
    )
    await mockProjectShell(page)
    await mockSchemaAndScopes(page, {
      scopingDimension: "account_id",
      scopeValues: [{ value: "acme_corp", eventCount: 10 }],
    })

    await page.goto(projectUrl("/agent"))
    // Wait for the tab strip to render (Overview is always there).
    await expect(
      page.getByRole("tab", { name: "Overview" }),
    ).toBeVisible({ timeout: 15_000 })
    await expect(
      page.getByRole("tab", { name: "Customers" }),
    ).not.toBeVisible()
  })

  test("Viewer with effective ProjectScopesRead grant → tab visible (action drives UI, not role label)", async ({
    page,
  }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    // Viewer at session level, but PD resolved ProjectScopesRead via
    // a per-project grant. The UI MUST honor the per-project action,
    // not the session role.
    // Grant the full set (the per-project Cedar engine resolved
    // ProjectScopesRead for this viewer). The UI must honour the action
    // grant regardless of session role label.
    await mockEffectiveActionsExcept(page, [], "ProjectViewer")
    await mockProjectShell(page)
    await mockSchemaAndScopes(page, {
      scopingDimension: "account_id",
      scopeValues: [{ value: "acme_corp", eventCount: 10 }],
    })

    await page.goto(projectUrl("/agent"))
    await expect(
      page.getByRole("tab", { name: "Customers" }),
    ).toBeVisible({ timeout: 15_000 })
  })

  test("Drilldown URL deep-link → access-denied banner when ProjectScopesRead missing", async ({
    page,
  }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    // Grant everything EXCEPT ProjectScopesRead → the rest of the page
    // renders normally, only the Customers tab should hide.
    await mockEffectiveActionsExcept(
      page,
      ["ProjectScopesRead"],
      "ProjectOperator",
    )
    await mockProjectShell(page)
    await mockSchemaAndScopes(page, {
      scopingDimension: "account_id",
      scopeValues: [{ value: "acme_corp", eventCount: 10 }],
    })

    // Operator deep-links straight to the drilldown URL — should see
    // the access-denied banner, not the drilldown.
    await page.goto(projectUrl("/agent/customers/acme_corp"))

    await expect(
      page.getByTestId("customer-drilldown-access-denied"),
    ).toBeVisible({ timeout: 15_000 })
    await expect(
      page.getByTestId("customer-drilldown-page"),
    ).not.toBeVisible()
  })
})

// ─────────────────────────────────────────────────────────────────────────────
// Multi-archetype proof — same UI works across customer vocabularies
// ─────────────────────────────────────────────────────────────────────────────

test.describe("Multi-archetype — Customers tab is dimension-agnostic", () => {
  // Each test confirms the same UI surface works for a different
  // archetype's scoping dimension. The data layer never assumes the
  // dim name; the UI label is canonical "Customers" per the design
  // decision (matches the user's vocabulary across all archetypes).

  const archetypes: ArchetypeFixture[] = [
    {
      scopingDimension: "account_id",
      scopeValues: [
        { value: "acme_corp", displayName: "Acme Corp", eventCount: 117 },
        { value: "beta_inc", eventCount: 42 },
      ],
    },
    {
      scopingDimension: "workspace_id",
      scopeValues: [
        { value: "ws_engineering", displayName: "Engineering Workspace", eventCount: 88 },
        { value: "ws_sales", eventCount: 24 },
      ],
    },
    {
      scopingDimension: "store_id",
      scopeValues: [
        { value: "store_us_west", displayName: "US West Store", eventCount: 200 },
        { value: "store_eu", eventCount: 91 },
      ],
    },
  ]

  for (const fixture of archetypes) {
    test(`scoping_dimension=${fixture.scopingDimension} → Customers tab lists scope values`, async ({
      page,
    }) => {
      await mockApi(page)
      await mockAuthAsAdmin(page)
      await mockEffectiveActionsExcept(page, [], "ProjectAdmin")
      await mockProjectShell(page)
      await mockSchemaAndScopes(page, fixture)

      await page.goto(projectUrl("/agent?tab=customers"))

      // Every scope value renders. data-testid uses the raw value as key.
      for (const sv of fixture.scopeValues) {
        await expect(
          page.getByTestId(`customers-tab-row-${sv.value}`),
        ).toBeVisible({ timeout: 15_000 })
      }

      // Display names take precedence when present; raw values fall back.
      for (const sv of fixture.scopeValues) {
        if (sv.displayName) {
          await expect(page.getByText(sv.displayName)).toBeVisible()
        } else {
          await expect(page.getByText(sv.value)).toBeVisible()
        }
      }
    })

    test(`drilldown for ${fixture.scopingDimension} → locked chip shows "<Label>: <display name>"`, async ({
      page,
    }) => {
      await mockApi(page)
      await mockAuthAsAdmin(page)
      await mockEffectiveActionsExcept(page, [], "ProjectAdmin")
      await mockProjectShell(page)
      await mockSchemaAndScopes(page, fixture)

      const first = fixture.scopeValues[0]!
      const firstValue = first.value
      await page.goto(projectUrl(`/agent/customers/${firstValue}`))

      // The chip reads "<Label>: <display name>" (UX-53: the dimension's
      // noun, e.g. `account_id` → "Account"); the raw value is shown — and
      // copyable — in the separate `customer-drilldown-scope-value` pill.
      const lockedChip = page.getByTestId("customer-drilldown-locked-chip")
      await expect(lockedChip).toBeVisible({ timeout: 15_000 })
      await expect(lockedChip).toContainText(
        `${chipLabelFor(fixture.scopingDimension)}: ${first.displayName ?? firstValue}`,
      )
      await expect(lockedChip).not.toContainText(`dim_${fixture.scopingDimension}`)
      await expect(page.getByTestId("customer-drilldown-scope-value")).toContainText(firstValue)
    })
  }
})

// ─────────────────────────────────────────────────────────────────────────────
// Cross-tenant + edge cases
// ─────────────────────────────────────────────────────────────────────────────

test.describe("Edge cases", () => {
  test("403 from /scopes → empty state, no crash", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockEffectiveActionsExcept(page, [], "ProjectAdmin")
    await mockProjectShell(page)
    await page.route(
      `**/api/v1/agents/${MOCK_AGENT_ID}/schema**`,
      (route) => {
        route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            tenant_id: "00000000-0000-0000-0000-000000000001",
            agent_id: MOCK_AGENT_ID,
            version: 1,
            scoping_dimension: "account_id",
            definition: {
              version: 1,
              scoping_dimension: "account_id",
              dimensions: [],
              enrichments: {},
            },
            created_at: "2026-01-01T00:00:00Z",
            applied_at: "2026-01-01T00:00:00Z",
            retired_at: null,
          }),
        })
      },
    )
    // Cross-tenant simulation: backend resolver 403/404s the scope read.
    await page.route(
      `**/api/v1/agents/${MOCK_AGENT_ID}/scopes**`,
      (route) => {
        route.fulfill({
          status: 403,
          contentType: "application/json",
          body: JSON.stringify({ error: "permission_denied" }),
        })
      },
    )

    await page.goto(projectUrl("/agent?tab=customers"))
    // Page should render some kind of empty/error state, not crash.
    // Specific assertion: the tab content area exists.
    await expect(
      page.locator('[role="tabpanel"], main, [data-testid="customers-tab"]'),
    ).toBeVisible({ timeout: 15_000 })
    // And the error didn't bubble as a Next.js error boundary.
    await expect(page.getByText(/error.*occurred|something went wrong/i)).not.toBeVisible()
  })

  test("empty scopes — no scope values yet → graceful empty state", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockEffectiveActionsExcept(page, [], "ProjectAdmin")
    await mockProjectShell(page)
    await mockSchemaAndScopes(page, {
      scopingDimension: "account_id",
      scopeValues: [], // populator hasn't run yet
    })

    await page.goto(projectUrl("/agent?tab=customers"))

    // Should render the empty state, not error.
    await expect(
      page.getByText(/no customers|no scope values/i),
    ).toBeVisible({ timeout: 15_000 })
  })

  test("schema not declared → Customers tab hidden even with ProjectScopesRead", async ({
    page,
  }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockEffectiveActionsExcept(page, [], "ProjectAdmin")
    await mockProjectShell(page)
    // 404 on schema = no schema declared yet
    await page.route(
      `**/api/v1/agents/${MOCK_AGENT_ID}/schema**`,
      (route) => {
        route.fulfill({
          status: 404,
          contentType: "application/json",
          body: JSON.stringify({ error: "schema not found" }),
        })
      },
    )

    await page.goto(projectUrl("/agent"))
    await expect(
      page.getByRole("tab", { name: "Overview" }),
    ).toBeVisible({ timeout: 15_000 })
    await expect(
      page.getByRole("tab", { name: "Customers" }),
    ).not.toBeVisible()
  })
})
