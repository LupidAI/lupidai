/**
 * S1-FE-CUSTOMERS-TAB — Customers tab + per-customer drilldown E2E.
 *
 * Verifies the user-facing flow promised by the spec:
 *   1. Login as admin → navigate to the project's agent page.
 *   2. The "Customers" tab is present in the strip when the agent has a
 *      scoping dimension declared on its live schema.
 *   3. Clicking the tab renders the customer table sourced from
 *      /api/v1/agents/:id/scopes.
 *   4. Clicking a customer row navigates to the drilldown URL and shows
 *      the locked-by-page predicate chip.
 *
 * Mocks the per-agent schema + scopes endpoints so the spec runs without
 * a live backend. The MOCK_AGENT_ID matches `mockProjectShell`'s default
 * agent UUID.
 */
import { test, expect } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const MOCK_AGENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

async function mockSchemaAndScopes(page: import("@playwright/test").Page) {
  // Schema declares `account_id` as the scoping dimension.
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
            dimensions: [
              {
                name: "account_id",
                source: { kind: "context", path: "account_id" },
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

  // Two scope_index entries: Acme + Beta.
  await page.route(
    `**/api/v1/agents/${MOCK_AGENT_ID}/scopes**`,
    (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          entries: [
            {
              value: "acme_corp",
              first_seen_at: "2026-05-01T00:00:00Z",
              last_seen_at: "2026-06-01T00:00:00Z",
              event_count: 117,
              metadata: {
                display_name: "Acme Corporation",
                owner_email: "ops@acme.example",
              },
              archived_at: null,
            },
            {
              value: "beta_inc",
              first_seen_at: "2026-05-15T00:00:00Z",
              last_seen_at: "2026-05-30T00:00:00Z",
              event_count: 42,
              metadata: {},
              archived_at: null,
            },
          ],
        }),
      })
    },
  )
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("Customers tab is visible when the agent has a scoping_dimension declared", async ({
  page,
}) => {
  await mockProjectShell(page)
  await mockSchemaAndScopes(page)

  await page.goto(projectUrl("/agent"))

  // Customers tab appears in the strip.
  const customersTab = page.getByRole("tab", { name: "Customers" })
  await expect(customersTab).toBeVisible({ timeout: 15_000 })
})

test("Customers tab lists the agent's scope_index rows and links to the drilldown", async ({
  page,
}) => {
  await mockProjectShell(page)
  await mockSchemaAndScopes(page)

  await page.goto(projectUrl("/agent?tab=customers"))

  // Table renders with both rows.
  await expect(
    page.getByTestId("customers-tab-row-acme_corp"),
  ).toBeVisible({ timeout: 15_000 })
  await expect(
    page.getByTestId("customers-tab-row-beta_inc"),
  ).toBeVisible()

  // Display name renders for Acme (display_name override); raw value
  // for Beta (no override).
  await expect(page.getByText("Acme Corporation")).toBeVisible()
  await expect(page.getByText("beta_inc")).toBeVisible()
})

test("Clicking a customer row navigates to the drilldown with the locked predicate chip", async ({
  page,
}) => {
  await mockProjectShell(page)
  await mockSchemaAndScopes(page)

  await page.goto(projectUrl("/agent?tab=customers"))

  const acmeLink = page.getByTestId("customers-tab-link-acme_corp")
  await expect(acmeLink).toBeVisible({ timeout: 15_000 })
  await acmeLink.click()

  // URL lands on the drilldown route.
  await expect(page).toHaveURL(
    /\/workspaces\/[^/]+\/projects\/[^/]+\/agent\/customers\/acme_corp$/,
  )

  // Header surfaces the display name + locked-by-page predicate chip. The
  // chip reads "<Label>: <display name>" (UX-53 — `account_id` → "Account");
  // the raw scope value lives in its own copyable `scope-value` pill.
  await expect(page.getByTestId("customer-drilldown-name")).toContainText(
    "Acme Corporation",
  )
  const lockedChip = page.getByTestId("customer-drilldown-locked-chip")
  await expect(lockedChip).toBeVisible()
  await expect(lockedChip).toContainText("Account: Acme Corporation")
  await expect(lockedChip).not.toContainText("dim_account_id")
  await expect(page.getByTestId("customer-drilldown-scope-value")).toContainText(
    "acme_corp",
  )
})
