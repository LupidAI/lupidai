/**
 * PRE-S2-10c — Push principals settings page smoke tests.
 *
 * Covers the 5 verification assertions from the spec:
 *   1. List page renders all non-revoked principals; revoked ones hidden
 *      behind a "Show revoked" toggle.
 *   2. Wizard's GHA shortcut: filling repo + branch yields the correct
 *      sub-pattern preview.
 *   3. Add → list refresh shows the new principal at the top.
 *   4. Revoke → confirmation modal → principal moves to the Revoked
 *      section.
 *   5. RBAC: ProjectAdmin / WorkspaceOwner can add/revoke; lower-priv
 *      roles see the buttons disabled with a tooltip.
 *
 * The backend route is `GET|POST|DELETE
 * /api/v1/agents/:agent_id/push-principals` per
 * `crates/agentum-api/src/routes/push_principals.rs`. The DELETE uses a
 * JSON body, not URL params — the test asserts the body shape.
 */
import { test, expect, type Page } from "@playwright/test"

import {
  mockApi,
  mockAuthAsAdmin,
  mockAuthAsViewer,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

const STUB_AGENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
const STUB_TENANT = "tnt_demo"
const NOW_ISO = "2026-05-20T00:00:00Z"
const LATER_ISO = "2026-05-20T01:00:00Z"

interface MockState {
  principals: Array<{
    tenant_id: string
    agent_id: string
    oidc_iss: string
    oidc_sub_pattern: string
    description: string | null
    created_by: string
    created_at: string
    revoked_at: string | null
  }>
}

/**
 * Wire up the push-principals endpoints with a small in-memory state
 * that simulates POST and DELETE. The handler matches GET/POST/DELETE
 * on the same path and dispatches by method.
 */
async function wirePushPrincipals(page: Page, state: MockState) {
  await page.route("**/api/v1/agents/*/push-principals", async (route) => {
    const method = route.request().method()
    if (method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ principals: state.principals }),
      })
      return
    }
    if (method === "POST") {
      const body = JSON.parse(route.request().postData() ?? "{}") as {
        oidc_iss: string
        oidc_sub_pattern: string
        description?: string
      }
      const added = {
        tenant_id: STUB_TENANT,
        agent_id: STUB_AGENT,
        oidc_iss: body.oidc_iss,
        oidc_sub_pattern: body.oidc_sub_pattern,
        description: body.description ?? null,
        created_by: "admin@agentum.local",
        created_at: LATER_ISO,
        revoked_at: null,
      }
      // newest-first ordering
      state.principals = [added, ...state.principals]
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify(added),
      })
      return
    }
    if (method === "DELETE") {
      const body = JSON.parse(route.request().postData() ?? "{}") as {
        oidc_iss: string
        oidc_sub_pattern: string
      }
      state.principals = state.principals.map((p) =>
        p.oidc_iss === body.oidc_iss &&
        p.oidc_sub_pattern === body.oidc_sub_pattern
          ? { ...p, revoked_at: LATER_ISO }
          : p,
      )
      await route.fulfill({ status: 204, body: "" })
      return
    }
    await route.fulfill({ status: 405, body: "" })
  })
}

test.describe("PRE-S2-10c — push principals (admin)", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("empty state, then add via GHA wizard, then revoke", async ({ page }) => {
    const state: MockState = { principals: [] }
    await wirePushPrincipals(page, state)

    await page.goto(projectUrl("/settings/push-principals"))

    // Empty state copy.
    await expect(page.getByTestId("push-principals-page")).toBeVisible({
      timeout: 15_000,
    })
    await expect(page.getByTestId("push-principals-empty")).toBeVisible()

    // Add button enabled for admin.
    await expect(
      page.getByTestId("push-principal-add-button"),
    ).toBeEnabled()
    await page.getByTestId("push-principal-add-button").click()

    // Step 1 — pick GitHub Actions.
    await expect(page.getByTestId("wizard-step-1")).toBeVisible()
    await page.getByTestId("wizard-provider-github_actions").click()
    await page.getByTestId("wizard-next").click()

    // Step 2 — fill repo + branch; assert preview = expected sub pattern.
    await expect(page.getByTestId("wizard-step-2-gha")).toBeVisible()
    await page.getByTestId("wizard-gha-repo").fill("acme/widget")
    // ref-type defaults to "branch"; refName defaults to "main"
    await expect(page.getByTestId("wizard-preview-pattern")).toHaveText(
      "repo:acme/widget:ref:refs/heads/main",
    )
    await page.getByTestId("wizard-next").click()

    // Step 3 — confirm payload contains the assembled fields.
    await expect(page.getByTestId("wizard-step-3")).toBeVisible()
    await expect(page.getByTestId("wizard-confirm-payload")).toContainText(
      "repo:acme/widget:ref:refs/heads/main",
    )
    await expect(page.getByTestId("wizard-confirm-payload")).toContainText(
      "https://token.actions.githubusercontent.com",
    )
    await page.getByTestId("wizard-submit").click()

    // List refresh — new principal visible in active list, empty state gone.
    await expect(page.getByTestId("push-principals-empty")).toHaveCount(0)
    await expect(
      page.getByTestId("push-principals-active-list"),
    ).toBeVisible()
    await expect(
      page.getByTestId("push-principals-active-list"),
    ).toContainText("repo:acme/widget:ref:refs/heads/main")

    // Revoke flow.
    await page
      .getByTestId(
        `push-principal-revoke-${encodeURIComponent("https://token.actions.githubusercontent.com")}-${encodeURIComponent("repo:acme/widget:ref:refs/heads/main")}`,
      )
      .click()
    await expect(
      page.getByTestId("push-principal-revoke-confirm"),
    ).toBeVisible()
    await page.getByTestId("push-principal-revoke-confirm-button").click()

    // After revoke: empty active list returns; revoked count = 1.
    await expect(page.getByTestId("push-principals-empty")).toBeVisible()

    // Show revoked toggle reveals the revoked-list section.
    await page.getByTestId("push-principals-toggle-revoked").click()
    await expect(
      page.getByTestId("push-principals-revoked-list"),
    ).toBeVisible()
    await expect(
      page.getByTestId("push-principals-revoked-list"),
    ).toContainText("repo:acme/widget:ref:refs/heads/main")
  })

  test("revoked principals are hidden until toggled", async ({ page }) => {
    const state: MockState = {
      principals: [
        {
          tenant_id: STUB_TENANT,
          agent_id: STUB_AGENT,
          oidc_iss: "https://token.actions.githubusercontent.com",
          oidc_sub_pattern: "repo:acme/widget:ref:refs/heads/main",
          description: "Prod releases",
          created_by: "admin@agentum.local",
          created_at: NOW_ISO,
          revoked_at: null,
        },
        {
          tenant_id: STUB_TENANT,
          agent_id: STUB_AGENT,
          oidc_iss: "https://token.actions.githubusercontent.com",
          oidc_sub_pattern: "repo:acme/old:ref:refs/heads/main",
          description: "Legacy",
          created_by: "ex-admin@agentum.local",
          created_at: NOW_ISO,
          revoked_at: LATER_ISO,
        },
      ],
    }
    await wirePushPrincipals(page, state)

    await page.goto(projectUrl("/settings/push-principals"))

    // Active list shows only the non-revoked one.
    await expect(
      page.getByTestId("push-principals-active-list"),
    ).toBeVisible()
    await expect(
      page.getByTestId("push-principals-active-list"),
    ).toContainText("repo:acme/widget")
    await expect(
      page.getByTestId("push-principals-active-list"),
    ).not.toContainText("repo:acme/old")

    // Revoked list is collapsed by default.
    await expect(
      page.getByTestId("push-principals-revoked-list"),
    ).toHaveCount(0)

    // Toggle reveals it.
    await page.getByTestId("push-principals-toggle-revoked").click()
    await expect(
      page.getByTestId("push-principals-revoked-list"),
    ).toContainText("repo:acme/old")
  })
})

test.describe("PRE-S2-10c — push principals (viewer RBAC)", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await mockProjectShell(page)
  })

  test("viewer sees the page read-only — Add disabled, no Revoke buttons", async ({
    page,
  }) => {
    const state: MockState = {
      principals: [
        {
          tenant_id: STUB_TENANT,
          agent_id: STUB_AGENT,
          oidc_iss: "https://token.actions.githubusercontent.com",
          oidc_sub_pattern: "repo:acme/widget:ref:refs/heads/main",
          description: null,
          created_by: "admin@agentum.local",
          created_at: NOW_ISO,
          revoked_at: null,
        },
      ],
    }
    await wirePushPrincipals(page, state)

    await page.goto(projectUrl("/settings/push-principals"))

    // The active list renders.
    await expect(
      page.getByTestId("push-principals-active-list"),
    ).toBeVisible()

    // Add button is disabled (the "disabled" variant has its own testid).
    await expect(
      page.getByTestId("push-principal-add-button-disabled"),
    ).toBeVisible()
    await expect(
      page.getByTestId("push-principal-add-button"),
    ).toHaveCount(0)

    // Revoke button is the disabled-tooltip variant for the visible row.
    await expect(
      page.getByTestId(
        `push-principal-revoke-disabled-${encodeURIComponent("https://token.actions.githubusercontent.com")}-${encodeURIComponent("repo:acme/widget:ref:refs/heads/main")}`,
      ),
    ).toBeVisible()
  })
})
