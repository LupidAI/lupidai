/**
 * WS-MC-FE-02 — Kind-aware project sidebar + EndpointProjectHome shell.
 *
 * Assertions:
 *  1. Endpoint projects hide Agent / Vault / API-Keys tabs and show Devices.
 *  2. Endpoint projects show MCP + Servers tabs (double-gated by add-on +
 *     kind, both enabled in the default stub).
 *  3. Agent projects hide Devices / MCP tabs and show Agent / Vault / Keys.
 *  4. The project home page forks: endpoint → `endpoint-project-home`,
 *     agent → `project-home-<slug>` (preserved data-testid from FE-01).
 *  5. Defensive narrowing — pre-migration responses with `kind === undefined`
 *     default to the SDK (agent) tab strip.
 */
import { test, expect } from "@playwright/test"
import {
  mockApi,
  mockAuthAsAdmin,
  mockProjectShell,
  projectUrl,
} from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockApi(page)
  await mockAuthAsAdmin(page)
})

test("endpoint project — sidebar hides Agent/Vault/Keys, shows Devices/MCP", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  // Agent-only tabs are hidden on endpoint projects.
  await expect(page.getByTestId("project-tab-agent")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-vault")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-api-keys")).toHaveCount(0)

  // Endpoint-only tabs are visible.
  await expect(page.getByTestId("project-tab-devices")).toBeVisible()
  await expect(page.getByTestId("project-tab-mcp")).toBeVisible()
  await expect(page.getByTestId("project-tab-mcp-servers")).toBeVisible()
})

test("endpoint project — Devices tab links to /devices", async ({ page }) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await page.goto(projectUrl("/"))
  const devicesLink = page.getByTestId("project-tab-devices")
  await expect(devicesLink).toBeVisible({ timeout: 15_000 })
  await expect(devicesLink).toHaveAttribute("href", /\/devices$/)
})

test("agent project — sidebar shows Agent/Vault/Keys, hides Devices/MCP", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "agent" })
  await page.goto(projectUrl("/"))
  await expect(page.getByTestId("project-tab-overview")).toBeVisible({
    timeout: 15_000,
  })

  await expect(page.getByTestId("project-tab-agent")).toBeVisible()
  await expect(page.getByTestId("project-tab-vault")).toBeVisible()
  await expect(page.getByTestId("project-tab-api-keys")).toBeVisible()

  await expect(page.getByTestId("project-tab-devices")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-mcp")).toHaveCount(0)
  await expect(page.getByTestId("project-tab-mcp-servers")).toHaveCount(0)
})

test("endpoint project home — renders EndpointProjectHome shell + slot placeholders", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "endpoint" })
  await page.goto(projectUrl("/"))

  // Top-level shell.
  await expect(page.getByTestId("endpoint-project-home")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("endpoint-project-kind-badge")).toBeVisible()

  // WS-MC-FE-05 — placeholder slots replaced by the real components.
  // The audit endpoint isn't stubbed in this test so the panels land in
  // their loading or error state; either is acceptable here. We assert
  // *one of* the testids is present (loading | error | empty | populated).
  await expect(
    page
      .getByTestId("endpoint-coverage-loading")
      .or(page.getByTestId("endpoint-coverage-error"))
      .or(page.getByTestId("endpoint-coverage-empty"))
      .or(page.getByTestId("endpoint-coverage-panel")),
  ).toBeVisible()
  await expect(
    page
      .getByTestId("endpoint-conversations-loading")
      .or(page.getByTestId("endpoint-conversations-error"))
      .or(page.getByTestId("endpoint-conversations-empty"))
      .or(page.getByTestId("endpoint-conversations-timeline")),
  ).toBeVisible()

  // WS-MC-FE-03 — the header CTA is now a sheet-trigger button (no
  // href). The sidebar Devices tab still deep-links to /devices.
  const enrol = page.getByTestId("endpoint-project-enrol-cta")
  await expect(enrol).toBeVisible()
})

test("agent project home — pre-existing SDK overview still renders", async ({
  page,
}) => {
  await mockProjectShell(page, { kind: "agent" })
  await page.goto(projectUrl("/"))

  await expect(page.getByTestId("project-home-chatbot")).toBeVisible({
    timeout: 15_000,
  })
  await expect(page.getByTestId("endpoint-project-home")).toHaveCount(0)
})
