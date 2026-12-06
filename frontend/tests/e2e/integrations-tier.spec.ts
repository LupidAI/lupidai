/**
 * WS-FE-TIER — integration-card tier-lock wiring.
 *
 * WS-V2-09c-phase-a note: integrations are project-only now (Q-09c.3
 * locked — the global `/integrations` URL was deleted). This spec used
 * to visit `/integrations?scope=tenant`; it now visits the project-
 * nested integrations page so the same card-state machine still
 * exercises the tier-lock path.
 *
 * The card-state machine + rendering (lock pill + "Upgrade to unlock"
 * CTA) is unchanged; this spec exercises the wired tenant tier (from
 * `useTenantTier()` → `GET /api/v1/tenants/:id`) driving the state:
 *
 *   1. tier=free      → a pro-required addon shows the tier-locked pill +
 *                       "Upgrade to unlock" CTA.
 *   2. tier=enterprise→ the same addon is NOT tier-locked.
 *   3. /tenants/:id 500 → no card tier-locked (fail-open via `?? ""`).
 *   4. /tenant/settings shows the tier via `data-testid="tenant-settings-tier"`.
 *
 * Harness note: modeled on `tenant-section.spec.ts` (`mockApi` +
 * `mockAuthAs*` + `page.route`). The session is mocked authenticated so
 * `useSession()` resolves a `tenant_id` (the hook is `enabled` only
 * then). We visit the project integrations route with `mockProjectShell`
 * supplying the project + effective-addons payload, and register the
 * addon-catalog / tenants overrides AFTER `mockApi()` so they win
 * (Playwright matches the last-registered route first).
 *
 * NB: never `waitForLoadState("networkidle")` — the dashboard polls/SSEs,
 * so networkidle never settles (documented frontend anti-pattern). Wait on
 * a testid instead.
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

// Matches the tenant_id baked into `mockAuthAsAdmin`'s session.
const TENANT_ID = "00000000-0000-0000-0000-000000000001"

// A single catalog entry that requires the "pro" tier. `category` is
// "observability" so it lands in the first rendered category section.
const PRO_ADDON_ID = "addon.observability.pro-trace"

const PRO_ADDON = {
  id: PRO_ADDON_ID,
  name: "Pro Trace",
  description: "Deep request tracing for Pro+ tenants.",
  kind: "observability",
  allowed_scopes: ["tenant", "workspace", "project"],
  default_state: "default_off",
  requires: [],
  recommended_for_archetypes: [],
  category: "observability",
  tagline: "Deep request tracing.",
  icon_name: "Activity",
  tier_required: "pro",
  documentation_url: null,
  vendor: "Lupid",
}

async function stubCatalog(page: Page) {
  await page.route("**/api/v1/addons/catalog**", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ addons: [PRO_ADDON] }),
    })
  })
}

async function stubProjectScopeData(page: Page) {
  // Project-scope shell: workspace + project records + effective addons
  // (with the pro addon NOT enabled so the tier-lock state surfaces).
  await mockProjectShell(page, {
    addons: { [PRO_ADDON_ID]: false },
  })
}

/** Register a `/tenants/:id` handler returning the given tier. Registered
 *  AFTER `mockApi()`'s generic `**​/api/v1/tenants**` so this more-specific
 *  single-tenant route wins. */
async function stubTenantTier(page: Page, tier: string) {
  await page.route("**/api/v1/tenants/*", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tenant_id: TENANT_ID,
        name: "Acme Corp",
        tier,
        created_at: "2024-01-01T00:00:00Z",
        updated_at: "2024-01-01T00:00:00Z",
      }),
    })
  })
}

/** `/tenants/:id` errors → the hook returns "" → fail-open (no tier-lock). */
async function stubTenantTierError(page: Page) {
  await page.route("**/api/v1/tenants/*", (route) => {
    route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({ error: "boom" }),
    })
  })
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  await stubProjectScopeData(page)
  await stubCatalog(page)
})

test("free tenant sees the pro add-on tier-locked", async ({ page }) => {
  await stubTenantTier(page, "free")

  await page.goto(projectUrl("/integrations"))

  // Page rendered.
  await expect(page.getByTestId("integrations-page")).toBeVisible()

  // The pro addon's card is present.
  await expect(
    page.getByTestId(`integration-card-${PRO_ADDON_ID}`),
  ).toBeVisible()

  // Tier-locked: the state pill shows the required tier, and the
  // "Upgrade to unlock" CTA is present.
  const pill = page.getByTestId(`integration-card-state-${PRO_ADDON_ID}`)
  await expect(pill).toBeVisible()
  await expect(pill).toContainText("pro")

  const cta = page.getByTestId(`integration-card-cta-${PRO_ADDON_ID}`)
  await expect(cta).toBeVisible()
  await expect(cta).toContainText("Upgrade to unlock")
})

test("enterprise tenant does NOT see the pro add-on tier-locked", async ({
  page,
}) => {
  await stubTenantTier(page, "enterprise")

  await page.goto(projectUrl("/integrations"))

  await expect(page.getByTestId("integrations-page")).toBeVisible()
  await expect(
    page.getByTestId(`integration-card-${PRO_ADDON_ID}`),
  ).toBeVisible()

  // Not tier-locked: the card's CTA (the testid is shared across ALL card
  // states) is the "Add to …" available-state action, NOT "Upgrade to unlock".
  const cta = page.getByTestId(`integration-card-cta-${PRO_ADDON_ID}`)
  await expect(cta).not.toContainText("Upgrade to unlock")
  await expect(cta).toContainText("Add to")
})

test("tenant-tier read error → no card tier-locked (fail-open)", async ({
  page,
}) => {
  await stubTenantTierError(page)

  await page.goto(projectUrl("/integrations"))

  await expect(page.getByTestId("integrations-page")).toBeVisible()
  await expect(
    page.getByTestId(`integration-card-${PRO_ADDON_ID}`),
  ).toBeVisible()

  // Fail-open: empty tier → tierAtLeast() treats it as sufficient → the
  // card is NOT tier-locked, so its (shared-testid) CTA is the available
  // "Add to …" action, not "Upgrade to unlock".
  const cta = page.getByTestId(`integration-card-cta-${PRO_ADDON_ID}`)
  await expect(cta).not.toContainText("Upgrade to unlock")
  await expect(cta).toContainText("Add to")
})

test("tenant settings surfaces the current tier", async ({ page }) => {
  await stubTenantTier(page, "pro")

  await page.goto("/tenant/settings")

  const tier = page.getByTestId("tenant-settings-tier")
  await expect(tier).toBeVisible()
  await expect(tier).toContainText("Pro")
})
