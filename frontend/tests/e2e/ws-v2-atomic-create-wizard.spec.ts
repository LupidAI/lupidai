/**
 * WS-V2-16 — Atomic create-project wizard (WS-V2-13).
 *
 * The wizard at `/workspaces/[ws]/projects/new` steps through Basics →
 * Agent → Add-ons → Confirm, then fires ONE `POST /workspaces/{ws}/projects`
 * (project + agent minted in a single transaction, no orphans). The
 * bootstrap credential is shown ONCE in-place on the terminal step.
 *
 * Mock-based: counts the create POST to prove it fires exactly once.
 */
import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin } from "./helpers/api-mock"

const WS = "ws_atomic"

const CATALOG = {
  addons: [
    {
      id: "addon.audit.core",
      name: "Core Audit",
      description: "Mandatory audit pipeline.",
      kind: "sink",
      allowed_scopes: ["tenant"],
      default_state: "mandatory",
      requires: [],
      recommended_for_archetypes: ["internal_copilot"],
      category: "observability",
      tagline: "Core audit pipeline",
      icon_name: "Archive",
      tier_required: null,
      documentation_url: null,
      vendor: "Lupid",
    },
    {
      id: "addon.detection.alerts",
      name: "Alerts",
      description: "Threshold + anomaly detectors.",
      kind: "detector",
      allowed_scopes: ["project"],
      default_state: "recommended_by_archetype",
      requires: ["addon.audit.core"],
      recommended_for_archetypes: ["internal_copilot"],
      category: "detection",
      tagline: "Alert on high-risk decisions",
      icon_name: "Bell",
      tier_required: null,
      documentation_url: null,
      vendor: "Lupid",
    },
  ],
}

interface Setup {
  postCount: { n: number }
}

async function setupWizard(page: import("@playwright/test").Page): Promise<Setup> {
  await mockApi(page)
  await mockAuthAsAdmin(page)
  // Workspace lookup the [ws] layout performs.
  await page.route(`**/api/v1/workspaces/${WS}`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        workspace_id: WS,
        name: "Atomic",
        slug: "atomic",
        cascade_tenant_admins: false,
        project_count: 0,
        member_count: 1,
        my_role: "WorkspaceOwner",
      }),
    }),
  )
  await page.route("**/api/v1/addons/catalog", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(CATALOG),
    }),
  )
  const postCount = { n: 0 }
  await page.route(`**/api/v1/workspaces/${WS}/projects`, async (route) => {
    if (route.request().method() !== "POST") return route.continue()
    postCount.n += 1
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      body: JSON.stringify({
        project_id: "prj_atomic",
        workspace_id: WS,
        tenant_id: "tnt_demo",
        name: "Support Copilot",
        slug: "support-copilot",
        archetype: "internal_copilot",
        agent_id: "agt_atomic",
        created_at: "2026-05-20T00:00:00Z",
        updated_at: "2026-05-20T00:00:00Z",
        addons: [],
        agent: { agent_id: "agt_atomic", name: "support-copilot-agent", status: "active" },
        credential: {
          session_jwt: "eyJhbGciOiJIUzI1NiJ9.ATOMIC_PAYLOAD.ATOMIC_SIG",
          public_key_pem: "-----BEGIN PUBLIC KEY-----\nATOMIC\n-----END PUBLIC KEY-----",
        },
      }),
    })
  })
  return { postCount }
}

async function walkToConfirm(page: import("@playwright/test").Page) {
  await page.goto(`/workspaces/${WS}/projects/new`)
  await expect(page.getByTestId("project-wizard")).toBeVisible({ timeout: 15_000 })
  // Step 0 — project type (PRE-S2-09). Web-based is the only MVP-1 active card.
  await expect(page.getByTestId("wizard-step-type-panel")).toBeVisible()
  await page.getByTestId("project-type-card-web-based").click()
  await page.getByTestId("wizard-step-type-next").click()
  // Step 1 — basics.
  await expect(page.getByTestId("wizard-step-1-panel")).toBeVisible()
  await page.getByTestId("project-name-input").fill("Support Copilot")
  await page.getByTestId("archetype-card-internal_copilot").click()
  await page.getByTestId("wizard-step-1-next").click()
  // Step 2 — agent.
  await expect(page.getByTestId("wizard-step-2-panel")).toBeVisible()
  await page.getByTestId("agent-purpose-input").fill("Help employees")
  await page.getByTestId("agent-framework-select").selectOption("langchain")
  await page.getByTestId("wizard-step-2-next").click()
  // Step 3 — add-ons.
  await expect(page.getByTestId("wizard-step-3-panel")).toBeVisible()
  await page.getByTestId("wizard-step-3-next").click()
  // Step 4 — confirm.
  await expect(page.getByTestId("wizard-step-4-panel")).toBeVisible()
}

test("atomic wizard — single POST mints project+agent, credential shown once", async ({
  page,
}) => {
  const { postCount } = await setupWizard(page)
  await walkToConfirm(page)
  await page.getByTestId("wizard-create-project").click()
  // Terminal credential panel renders in-place.
  await expect(page.getByTestId("wizard-step-credential-panel")).toBeVisible({
    timeout: 5_000,
  })
  await expect(page.getByTestId("wizard-create-credential")).toContainText(
    "ATOMIC_PAYLOAD",
  )
  await expect(page.getByText(/shown ONCE/i)).toBeVisible()
  await expect(page.getByTestId("wizard-create-copy")).toBeVisible()
  await expect(page.getByTestId("wizard-go-to-project")).toBeVisible()
  // Exactly one create POST fired.
  expect(postCount.n).toBe(1)
  // And the wizard form is gone (no double-submit affordance left).
  await expect(page.getByTestId("wizard-create-project")).toHaveCount(0)
})

test("atomic wizard — step gating blocks Next until each step is valid", async ({
  page,
}) => {
  await setupWizard(page)
  await page.goto(`/workspaces/${WS}/projects/new`)
  await expect(page.getByTestId("project-wizard")).toBeVisible({ timeout: 15_000 })
  // Step 0: type selection (PRE-S2-09). Web-based is mandatory at MVP-1.
  await expect(page.getByTestId("wizard-step-type-panel")).toBeVisible()
  await page.getByTestId("project-type-card-web-based").click()
  await page.getByTestId("wizard-step-type-next").click()
  // Step 1: Next disabled until name + archetype.
  await expect(page.getByTestId("wizard-step-1-next")).toBeDisabled()
  await page.getByTestId("project-name-input").fill("Support Copilot")
  await expect(page.getByTestId("wizard-step-1-next")).toBeDisabled()
  await page.getByTestId("archetype-card-internal_copilot").click()
  await expect(page.getByTestId("wizard-step-1-next")).toBeEnabled()
  await page.getByTestId("wizard-step-1-next").click()
  // Step 2: Next disabled until purpose + framework.
  await expect(page.getByTestId("wizard-step-2-next")).toBeDisabled()
  await page.getByTestId("agent-purpose-input").fill("Help employees")
  await page.getByTestId("agent-framework-select").selectOption("openai")
  await expect(page.getByTestId("wizard-step-2-next")).toBeEnabled()
})

test("atomic wizard — recommended add-ons are pre-seeded for the archetype", async ({
  page,
}) => {
  await setupWizard(page)
  await page.goto(`/workspaces/${WS}/projects/new`)
  await expect(page.getByTestId("project-wizard")).toBeVisible({ timeout: 15_000 })
  await page.getByTestId("project-name-input").fill("Support Copilot")
  await page.getByTestId("archetype-card-internal_copilot").click()
  await page.getByTestId("wizard-step-1-next").click()
  await page.getByTestId("agent-purpose-input").fill("Help employees")
  await page.getByTestId("agent-framework-select").selectOption("langchain")
  await page.getByTestId("wizard-step-2-next").click()
  // The internal_copilot archetype recommends audit.core (mandatory) +
  // detection.alerts (recommended_by_archetype) — both pre-toggled on.
  await expect(
    page.getByTestId("wizard-addon-toggle-addon.audit.core"),
  ).toHaveAttribute("aria-pressed", "true")
  await expect(
    page.getByTestId("wizard-addon-toggle-addon.detection.alerts"),
  ).toHaveAttribute("aria-pressed", "true")
  // The mandatory add-on cannot be toggled off.
  await expect(
    page.getByTestId("wizard-addon-toggle-addon.audit.core"),
  ).toBeDisabled()
})
