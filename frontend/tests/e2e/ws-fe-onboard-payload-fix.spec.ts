import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
} from "./helpers/api-mock"
import type { CreateProjectRequest } from "../../lib/types"

/**
 * WS-FE-ONBOARD-PAYLOAD-FIX (rewritten for WS-V2-16).
 *
 * The original spec exercised the standalone `/onboard` agent wizard,
 * asserting it POSTed all 6 required fields to `…/onboard-agent`. WS-V2-13
 * DELETED that route: agents are now minted atomically with the project in
 * ONE `POST /workspaces/{ws}/projects` whose body nests the agent payload
 * under `agent: { name, purpose, framework, declared_tools, data_classes }`
 * (`owner_email` is backfilled server-side, so the wizard omits it).
 *
 * This rewrite preserves the original intent — "the agent fields actually
 * reach the backend, fully populated" — against the new atomic wizard at
 * `/workspaces/[ws]/projects/new`.
 */

const WS_ID = "ws_acme"

test.describe("WS-V2 atomic create — nested agent payload reaches the backend", () => {
  test("create POST nests the full agent payload", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
    // The wizard fetches the kind-filtered add-on catalog. Stub it empty
    // (custom archetype recommends nothing) so the query resolves.
    await page.route("**/api/v1/addons/catalog**", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ addons: [] }),
      }),
    )

    const captured: { body: CreateProjectRequest | null } = { body: null }
    await page.route(
      `**/api/v1/workspaces/${WS_ID}/projects`,
      async (route) => {
        if (route.request().method() !== "POST") return route.continue()
        captured.body = JSON.parse(
          route.request().postData() ?? "{}",
        ) as CreateProjectRequest
        await route.fulfill({
          status: 201,
          contentType: "application/json",
          body: JSON.stringify({
            project_id: "prj_new",
            workspace_id: WS_ID,
            tenant_id: "tnt_demo",
            name: "Support Bot",
            slug: "support-bot",
            archetype: "custom",
            agent_id: "agt_new",
            created_at: "2026-05-20T00:00:00Z",
            updated_at: "2026-05-20T00:00:00Z",
            addons: [],
            agent: { agent_id: "agt_new", name: "support-bot", status: "active" },
            credential: { session_jwt: "stub-jwt", public_key_pem: "stub-pem" },
          }),
        })
      },
    )

    await page.goto(`/workspaces/${WS_ID}/projects/new`)
    await expect(page.getByTestId("project-wizard")).toBeVisible({ timeout: 15_000 })

    // Step 1 — what are you governing (SDK).
    await page.getByTestId("wizard-kind-agent").click()
    await page.getByTestId("wizard-step-1-next").click()

    // Step 2 — name + agent fields. The agent name is derived from the
    // project name (UX-50): "Support Bot" → "support-bot".
    await page.getByTestId("project-name-input").fill("Support Bot")
    await page.getByTestId("agent-purpose-input").fill("Test purpose for the spec")
    await page.getByTestId("agent-framework-select").selectOption("custom")
    const create = page.getByTestId("wizard-create-project")
    await expect(create).toBeEnabled({ timeout: 5_000 })
    await create.click()

    await expect.poll(() => captured.body, { timeout: 5_000 }).not.toBeNull()
    const body = captured.body!
    expect(body).toMatchObject({
      name: "Support Bot",
      archetype: "custom",
    })
    // The agent sub-payload carries the 5 fields the wizard collects.
    expect(body.agent).toMatchObject({
      name: "support-bot",
      purpose: "Test purpose for the spec",
      framework: "custom",
      declared_tools: [],
      data_classes: [],
    })
    // owner_email is backfilled server-side → the wizard omits it.
    expect(body.agent.owner_email).toBeUndefined()
  })

  test("Create button disabled until purpose + framework supplied", async ({
    page,
  }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
    // The wizard fetches the kind-filtered add-on catalog. Stub it empty
    // (custom archetype recommends nothing) so the query resolves.
    await page.route("**/api/v1/addons/catalog**", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ addons: [] }),
      }),
    )

    await page.goto(`/workspaces/${WS_ID}/projects/new`)
    await expect(page.getByTestId("project-wizard")).toBeVisible({ timeout: 15_000 })
    // Step-1 Next enables once a kind is picked.
    await expect(page.getByTestId("wizard-step-1-next")).toBeDisabled()
    await page.getByTestId("wizard-kind-agent").click()
    await expect(page.getByTestId("wizard-step-1-next")).toBeEnabled()
    await page.getByTestId("wizard-step-1-next").click()
    // Create stays disabled until name + purpose + framework are filled.
    const create = page.getByTestId("wizard-create-project")
    await page.getByTestId("project-name-input").fill("Support Bot")
    await expect(create).toBeDisabled()
    await page.getByTestId("agent-purpose-input").fill("p")
    await expect(create).toBeDisabled()
    await page.getByTestId("agent-framework-select").selectOption("custom")
    await expect(create).toBeEnabled()
  })
})
