import { test, expect } from "@playwright/test"
import { mockApi, mockAuthAsAdmin, mockProjectShell, projectUrl } from "./helpers/api-mock"

test.beforeEach(async ({ page }) => {
  await mockAuthAsAdmin(page)
  await mockApi(page)
  await mockProjectShell(page)
})

/**
 * The policies page is project-scoped: the agent is fixed by the project
 * context (`mockProjectShell` stubs the project agent as Alice), so there is
 * no agent rail / combobox to drive. The page has two views, switched via
 * the header toggle (`policies-view-summary` / `policies-view-cedar`) and
 * mirrored in the URL as `?view=cedar` (Summary is the default and carries
 * no param). The Cedar textarea only exists in the Cedar view.
 *
 * Header layout (W4 UX overhaul):
 *   [Summary|Cedar] [Guided builder]   [New rule | Save]   [⋯]
 * "Bulk import", "Force reload policies" and "Policy guide" live in the ⋯
 * overflow menu (`policies-page-header-overflow`, items
 * `policies-overflow-import|reload|guide`).
 *
 * Right-hand panel tabs: Simulator (default for non-endpoint projects),
 * Files (with a count badge) and Coverage (`policies-tab-coverage`).
 */

const CEDAR_URL = projectUrl("/policies?view=cedar")

// ── Basic page load ────────────────────────────────────────────────────────

test("policies page — loads with heading", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  await expect(page.locator("h1").first()).toContainText("Policies")
})

test("policies page — Force reload lives in the overflow menu", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  // Not a top-level button any more.
  await expect(page.getByRole("button", { name: /hot-reload|force reload/i })).toHaveCount(0)
  await page.getByTestId("policies-page-header-overflow").click()
  await expect(page.getByTestId("policies-overflow-reload")).toBeVisible()
  await expect(page.getByTestId("policies-overflow-import")).toBeVisible()
  await expect(page.getByTestId("policies-overflow-guide")).toBeVisible()
})

test("policies page — Simulator tab is default", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  const simTab = page.getByRole("tab", { name: /simulator/i })
  await expect(simTab).toHaveAttribute("aria-selected", "true")
})

// ── View switch (Summary ⇄ Cedar) ─────────────────────────────────────────

test("policies page — Summary is the default view; Cedar editor is hidden", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("policies-view-summary")).toHaveAttribute("aria-pressed", "true")
  await expect(page.getByTestId("policies-view-cedar")).toHaveAttribute("aria-pressed", "false")
  await expect(page.getByTestId("policy-cedar-editor")).toHaveCount(0)
})

test("policies page — switching to Cedar shows the editor and updates the URL", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  await page.getByTestId("policies-view-cedar").click()
  await expect(page.getByTestId("policies-view-cedar")).toHaveAttribute("aria-pressed", "true")
  await expect(page.getByTestId("policy-cedar-editor")).toBeVisible()
  await expect(page).toHaveURL(/[?&]view=cedar/)
})

test("policies page — ?view=cedar deep link loads the project agent's policy into the editor", async ({ page }) => {
  await page.goto(CEDAR_URL)
  await page.waitForLoadState("networkidle")
  // The project agent (Alice) is fixed by the project context; the mock
  // returns a permit policy for it.
  const textarea = page.getByTestId("policy-cedar-editor")
  await expect(textarea).toBeVisible()
  await expect(textarea).toHaveValue(/permit/)
})

test("policies page — Run-simulation button is available for the project agent", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  // The agent is pre-selected by the project context, so the simulator
  // form (including the Run button) renders without any picking step.
  await expect(page.getByText(/select an agent to simulate/i)).toHaveCount(0)
  await expect(page.getByRole("button", { name: /run simulation/i })).toBeVisible()
})

// ── Dirty state ────────────────────────────────────────────────────────────

test("policies page — editing in the Cedar view flags unsaved changes and shows Save", async ({ page }) => {
  await page.goto(CEDAR_URL)
  await page.waitForLoadState("networkidle")

  const textarea = page.getByTestId("policy-cedar-editor")
  await expect(textarea).toHaveValue(/permit/)
  await textarea.click()
  await page.keyboard.press("End")
  await page.keyboard.type("\n// dirty edit")

  await expect(page.getByText("Unsaved changes")).toBeVisible()
  await expect(page.getByTestId("policy-save-button")).toBeVisible()
})

test("policies page — clean editor shows 'New rule' instead of Save", async ({ page }) => {
  await page.goto(CEDAR_URL)
  await page.waitForLoadState("networkidle")
  await expect(page.getByTestId("policy-cedar-editor")).toHaveValue(/permit/)
  await expect(page.getByTestId("policy-save-button")).toHaveCount(0)
  await expect(page.getByTestId("policies-new-rule-link")).toBeVisible()
  await expect(page.getByText("Unsaved changes")).toHaveCount(0)
})

// ── Files tab badge ───────────────────────────────────────────────────────

test("policies page — Files tab badge shows total count by default", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  // Mock returns three policy files → badge = 3.
  const filesTab = page.getByRole("tab", { name: /^files/i })
  await expect(filesTab).toContainText("3")
})

test("policies page — Files tab badge reflects the agent-only filter", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")

  await page.getByRole("tab", { name: /^files/i }).click()
  // Filter to UUID-named (agent) policies — mock has 1 such file.
  const agentBtn = page.getByRole("button", { name: /^agent$/i })
  await expect(agentBtn).toBeVisible()
  await agentBtn.click()
  await expect(page.getByRole("tab", { name: /^files/i })).toContainText("1")
})

// ── File size formatting ──────────────────────────────────────────────────

test("policies page — sub-1KB files display in bytes (not 0.0 KB)", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  await page.getByRole("tab", { name: /^files/i }).click()
  // Mock: agent policy = 256 bytes ("256 B"), mcp.cedar = 2048 bytes ("2.0 KB").
  await expect(page.getByText("256 B").first()).toBeVisible()
  await expect(page.getByText("2.0 KB").first()).toBeVisible()
})

// ── Coverage (formerly "Analytics") ───────────────────────────────────────

test("policies page — Coverage shows realistic coverage ratio", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  await page.getByTestId("policies-tab-coverage").click()
  // Mock: 2 registered agents, 1 has a policy.
  await expect(page.getByText("1 / 2")).toBeVisible()
})

test("policies page — Coverage tab loads without crash", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")
  const tab = page.getByTestId("policies-tab-coverage")
  await expect(tab).toContainText(/coverage/i)
  await tab.click()
  await expect(tab).toHaveAttribute("aria-selected", "true")
  await expect(page.getByText(/agent policy coverage/i)).toBeVisible()
})

// ── End-to-end simulation ─────────────────────────────────────────────────

test("policies page — can complete a full simulation for the project agent", async ({ page }) => {
  await page.goto(projectUrl("/policies"))
  await page.waitForLoadState("networkidle")

  // Agent is pre-selected by the project context; simulator form is live.
  await expect(page.getByRole("button", { name: /run simulation/i })).toBeVisible()

  // Quick-chip for action.
  await page.locator("button").filter({ hasText: /^http\.get$/ }).first().click()
  // Resource.
  await page.locator("#sim-resource").fill("api.example.com")
  // Run.
  await page.getByRole("button", { name: /run simulation/i }).click()
  await expect(page.getByText(/request permitted/i)).toBeVisible()
})
