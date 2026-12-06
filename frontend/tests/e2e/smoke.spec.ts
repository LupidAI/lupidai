import { test, expect } from "@playwright/test"
import { mockApi } from "./helpers/api-mock"

/**
 * Smoke tests: verify every page loads without JS errors and has correct heading.
 * Uses API mocks so no Rust backend required.
 */

test.beforeEach(async ({ page }) => {
  await mockApi(page)
})

// Headings reflect current dashboard copy; UX updates over time mean tests
// must follow the design rather than asserting a frozen string.
const pages = [
  { path: "/", heading: "Security Posture" },
  // WS-30a: /agents, /shadow, /orphans removed — pages deleted by WS-30.
  // /audit uses a full-bleed immersive layout with no h1 heading — tested separately in audit-redesign.spec.ts
  { path: "/alerts", heading: "Threat monitor" },
  { path: "/hitl", heading: "Pending approvals" },
  { path: "/sessions", heading: "Sessions" },
  { path: "/policies", heading: "Policies" },
  { path: "/compliance", heading: "Compliance" },
  { path: "/vault", heading: "Vault" },
  { path: "/mcp", heading: "MCP" },
]

for (const { path, heading } of pages) {
  test(`${path} — loads and shows heading`, async ({ page }) => {
    const errors: string[] = []
    page.on("pageerror", (err) => errors.push(err.message))

    await page.goto(path)
    await page.waitForLoadState("networkidle")

    // Heading should be visible
    const h1 = page.locator("h1").first()
    await expect(h1).toBeVisible({ timeout: 5000 })
    await expect(h1).toContainText(heading)

    // No uncaught JS errors
    expect(errors.filter((e) => !e.includes("ResizeObserver"))).toHaveLength(0)
  })
}

test("/ — shows stat cards", async ({ page }) => {
  await page.goto("/")
  await page.waitForLoadState("networkidle")
  // Dashboard surfaces a stat tile for fleet/threat/policy summary; the
  // current copy labels these "FLEET HEALTH", "THREAT SIGNAL", "POLICY EFF."
  // and "PENDING ACTIONS". Asserting on the section header text is more
  // robust than a class selector — the layout is restyled frequently but
  // the conceptual cards persist.
  await expect(page.getByText(/FLEET HEALTH/i).first()).toBeVisible()
})

test("sidebar navigation — links are present", async ({ page }) => {
  await page.goto("/")
  await page.waitForLoadState("networkidle")
  // The dashboard sidebar surfaces button roles, not link roles, for top-
  // level groupings — and the heading text is "Agents" / "Observability"
  // / "Policy" / "Infrastructure". Verify the group buttons rather than
  // anchor links so the assertion survives router restructures.
  await expect(page.getByRole("button", { name: /agents/i }).first()).toBeVisible()
  await expect(page.getByRole("button", { name: /policy/i }).first()).toBeVisible()
})
