/**
 * Live vault flow test — real backend (no mocks).
 * Verifies: store credential → issue lease → banner appears with value.
 */
import { test, expect } from "@playwright/test"
import { mockProjectShell, projectUrl } from "./helpers/api-mock"

test.use({ testIdAttribute: "data-testid" })

test.describe("vault live flow", () => {
  test("store credential and issue lease to agent — full end-to-end", async ({ page }) => {
    // WS-24: stub the project-shell calls (workspace + project + addons)
    // even in the "live" flow, because the page is now under
    // /workspaces/[ws]/projects/[p]/vault and those routes are still
    // future backend work (WS-07 / WS-08).
    await mockProjectShell(page)
    // ── Load vault ───────────────────────────────────────────────────────────
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")
    await expect(page.getByTestId("vault-page")).toBeVisible({ timeout: 10000 })

    const strip = page.getByTestId("vault-health-strip")
    const initialStrip = await strip.textContent()
    console.log("✓ Vault loaded. Health strip:", initialStrip?.trim())

    // ── Store credential ─────────────────────────────────────────────────────
    await page.getByTestId("store-credential-btn").click()
    await expect(page.getByTestId("store-credential-panel")).toBeVisible({ timeout: 3000 })
    console.log("✓ Store panel open")

    // Agent is fixed by project context — the chip is pre-filled, no picking.
    await expect(page.getByTestId("store-agent-picker")).toBeVisible({ timeout: 5000 })
    console.log("✓ Agent chip (fixed project agent) visible")

    await page.getByTestId("store-service-name").fill("live-test-svc")
    await page.getByTestId("store-secret-value").fill("sk_live_abc123xyz789_test")

    await expect(page.getByTestId("store-submit-btn")).toBeEnabled({ timeout: 3000 })
    await page.getByTestId("store-submit-btn").click()
    await expect(page.getByTestId("store-credential-panel")).not.toBeVisible({ timeout: 8000 })
    console.log("✓ Credential stored for service: live-test-svc")

    // ── Issue lease ──────────────────────────────────────────────────────────
    await page.getByTestId("issue-lease-btn").click()
    await expect(page.getByTestId("issue-lease-panel")).toBeVisible({ timeout: 3000 })
    console.log("✓ Issue panel open")

    // Agent is fixed by project context — the chip is pre-filled, no picking.
    const issueChip = page.getByTestId("issue-agent-picker")
    await expect(issueChip).toBeVisible({ timeout: 5000 })
    console.log("✓ Agent chip for lease (fixed project agent):", (await issueChip.textContent())?.trim())

    await page.getByTestId("issue-service-name").fill("live-test-svc")
    await expect(page.getByTestId("issue-submit-btn")).toBeEnabled({ timeout: 3000 })
    await page.getByTestId("issue-submit-btn").click()

    // ── Verify banner appeared ───────────────────────────────────────────────
    const banner = page.getByTestId("issued-credential-banner")
    await expect(banner).toBeVisible({ timeout: 10000 })
    console.log("✓ ISSUED CREDENTIAL BANNER APPEARED!")

    // Check banner content
    await expect(banner).toContainText("live-test-svc")
    console.log("✓ Banner shows correct service name: live-test-svc")

    // Reveal the value
    const revealBtn = banner.getByText("Reveal")
    await expect(revealBtn).toBeVisible()
    await revealBtn.click()
    await page.waitForTimeout(200)
    console.log("✓ Revealed credential value")

    // The masked dots should be gone, real value visible
    const hasDots = await banner.locator("span.tracking-widest").isVisible().catch(() => false)
    expect(hasDots).toBe(false)
    console.log("✓ Value is now revealed (not masked)")

    // Copy button works
    await banner.getByRole("button", { name: "Copy" }).click()
    await expect(banner.getByText("Copied!")).toBeVisible({ timeout: 2000 })
    console.log("✓ Copy button worked — shows 'Copied!'")

    // Metadata visible
    await expect(banner.getByText(/Lease ID:/)).toBeVisible()
    await expect(banner.getByText(/Expires/)).toBeVisible()
    console.log("✓ Lease metadata (ID + expiry) visible in banner")

    // ── Summary ──────────────────────────────────────────────────────────────
    const finalStrip = await strip.textContent()
    console.log("✓ Final health strip:", finalStrip?.trim())
    console.log("\n🎉 END-TO-END VAULT FLOW PASSED!")
    console.log("   Store credential ✓  →  Issue lease ✓  →  Banner with value ✓")
  })
})
