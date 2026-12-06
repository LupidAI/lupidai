/**
 * Vault page E2E tests — redesigned inline-panel architecture.
 *
 * Covers:
 *  - Page loads: health strip, header, credential rail, lease feed
 *  - RBAC: Store Credential (admin-only), Issue Lease (operator+)
 *  - Store Credential panel: opens, validates, submits, closes
 *  - Issue Lease panel: opens, pre-fills, duration selection, submits
 *  - Keyboard shortcuts: s → store panel, n → issue panel, Escape → close
 *  - Credential rail: service grouping, "All services" selection
 *  - Lease feed: grouped sections, copy button, inline revoke flow
 *  - Data-testid completeness for all interactive elements
 *
 * Uses API mocks — no live backend required.
 */
import { test, expect, type Page } from "@playwright/test"
import { mockApi, mockAuthAsAdmin, mockAuthAsOperator, mockAuthAsViewer, mockProjectShell, projectUrl } from "./helpers/api-mock"

const FUTURE = new Date(Date.now() + 2 * 3_600_000).toISOString() // +2h
const EXPIRED = new Date(Date.now() - 60_000).toISOString()       // -1min

const MOCK_ACTIVE_LEASE = {
  lease_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  service_name: "stripe-api",
  cred_type: "api_key",
  backend: "static",
  issued_at: new Date(Date.now() - 30 * 60_000).toISOString(),
  expires_at: FUTURE,
  status: "active",
}

const MOCK_EXPIRED_LEASE = {
  lease_id: "cccccccc-dddd-eeee-ffff-aaaaaaaaaaaa",
  agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  service_name: "github-token",
  cred_type: "api_key",
  backend: "static",
  issued_at: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  expires_at: EXPIRED,
  status: "active",
}

const MOCK_REVOKED_LEASE = {
  lease_id: "dddddddd-eeee-ffff-0000-bbbbbbbbbbbb",
  agent_id: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
  service_name: "stripe-api",
  cred_type: "api_key",
  backend: "static",
  issued_at: new Date(Date.now() - 60 * 60_000).toISOString(),
  expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
  status: "revoked",
}

type MockPage = Parameters<typeof mockApi>[0]

function vaultRoute(page: MockPage, leases = [MOCK_ACTIVE_LEASE]) {
  return page.route("**/api/v1/vault**", (route) => {
    const method = route.request().method()
    const url = route.request().url()
    if (method === "POST" && url.includes("/vault/credentials")) {
      route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({ cred_id: "test-cred-001", stored: true }) })
    } else if (method === "POST" && url.includes("/vault/issue")) {
      route.fulfill({ status: 201, contentType: "application/json", body: JSON.stringify({
        lease_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        value: "sk_test_mock_value",
        expires_at: FUTURE,
        credential_type: "api_key",
        header_name: "X-Api-Key",
        backend: "static",
      }) })
    } else if (method === "DELETE") {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ revoked: true }) })
    } else {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases, total: leases.length }) })
    }
  })
}

// ── Page load ─────────────────────────────────────────────────────────────────

test.describe("vault page — basic load", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("loads with vault-page testid and Vault heading", async ({ page }) => {
    const errors: string[] = []
    page.on("pageerror", (err) => errors.push(err.message))

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='vault-page']")).toBeVisible({ timeout: 8000 })
    await expect(page.locator("h1").first()).toContainText("Vault")
    expect(errors.filter(e => !e.includes("ResizeObserver"))).toHaveLength(0)
  })

  test("health strip is visible with stat labels", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const strip = page.locator("[data-testid='vault-health-strip']")
    await expect(strip).toBeVisible()
    await expect(strip.getByText("services")).toBeVisible()
    await expect(strip.getByText("active leases")).toBeVisible()
  })

  test("credential rail renders with All services row", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='credential-rail']")).toBeVisible()
    await expect(page.locator("[data-testid='service-all']")).toBeVisible()
  })

  test("lease feed renders with empty state when no leases", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='lease-feed']")).toBeVisible()
    await expect(page.getByText(/no credential leases issued yet/i)).toBeVisible()
  })

  test("refresh button is visible", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='refresh-btn']")).toBeVisible()
  })
})

// ── Active lease rendering ────────────────────────────────────────────────────

test.describe("vault page — active lease", () => {
  test.beforeEach(async ({ page }) => {
    await vaultRoute(page, [MOCK_ACTIVE_LEASE])
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/agents/stats**", (route) => {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 2, suspended: 0, quarantined: 0, decommissioned: 0, total: 2 }) })
    })
    await page.route("**/api/v1/agents**", (route) => {
      const url = route.request().url()
      if (url.includes("/stats")) {
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 2, suspended: 0, quarantined: 0, decommissioned: 0, total: 2 }) })
      } else {
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
          agents: [
            { agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "Alice Agent", status: "active", owner_email: "alice@example.com", purpose: "Test", declared_tools: [] },
            { agent_id: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", name: "Bob Agent", status: "active", owner_email: "bob@example.com", purpose: "Test", declared_tools: [] },
          ],
          total: 2,
        }) })
      }
    })
    await page.route("**/api/v1/shadow**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) }))
    await page.route("**/api/v1/health**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) }))
  })

  test("lease row renders with correct testid", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeVisible()
  })

  test("service appears in credential rail", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='service-item-stripe-api']")).toBeVisible()
  })

  test("clicking service filters lease feed", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='service-item-stripe-api']").click()
    await expect(page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeVisible()
  })

  test("active status pill is shown in lease row", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)
    await expect(row.getByText("active")).toBeVisible()
  })

  test("agent name is resolved from agent list", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)
    await expect(row.getByText("Alice Agent")).toBeVisible()
  })

  test("ttl bar renders inside lease row", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='ttl-bar-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeVisible()
  })

  test("copy lease ID button is attached to row", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='copy-lease-id-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeAttached()
  })

  test("revoke button visible on hover", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)
    await row.hover()
    await expect(page.locator(`[data-testid='revoke-btn-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeVisible()
  })

  test("revoke opens inline confirmation row", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)
    await row.hover()
    await page.locator(`[data-testid='revoke-btn-${MOCK_ACTIVE_LEASE.lease_id}']`).click()

    await expect(page.locator(`[data-testid='revoke-confirm-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeVisible()
    await expect(page.locator(`[data-testid='revoke-cancel-${MOCK_ACTIVE_LEASE.lease_id}']`)).toBeVisible()
    await expect(page.getByText("Revoke this lease?")).toBeVisible()
  })

  test("cancel revoke — no DELETE call made", async ({ page }) => {
    let deleteCount = 0
    await page.route("**/api/v1/vault/leases/**", (route) => {
      if (route.request().method() === "DELETE") deleteCount++
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ revoked: true }) })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)
    await row.hover()
    await page.locator(`[data-testid='revoke-btn-${MOCK_ACTIVE_LEASE.lease_id}']`).click()
    await page.locator(`[data-testid='revoke-cancel-${MOCK_ACTIVE_LEASE.lease_id}']`).click()

    await expect(page.locator(`[data-testid='revoke-confirm-${MOCK_ACTIVE_LEASE.lease_id}']`)).not.toBeVisible()
    expect(deleteCount).toBe(0)
  })

  test("confirm revoke shows success toast", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_ACTIVE_LEASE.lease_id}']`)
    await row.hover()
    await page.locator(`[data-testid='revoke-btn-${MOCK_ACTIVE_LEASE.lease_id}']`).click()
    await page.locator(`[data-testid='revoke-confirm-${MOCK_ACTIVE_LEASE.lease_id}']`).click()

    await expect(page.getByText(/lease revoked/i)).toBeVisible({ timeout: 5000 })
  })
})

// ── Expired lease display ────────────────────────────────────────────────────

test.describe("vault page — expired lease", () => {
  test.beforeEach(async ({ page }) => {
    await vaultRoute(page, [MOCK_EXPIRED_LEASE])
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/agents**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [], total: 0 }) }))
    await page.route("**/api/v1/agents/stats**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }) }))
    await page.route("**/api/v1/shadow**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) }))
    await page.route("**/api/v1/health**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) }))
  })

  test("expired lease row renders", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='lease-row-${MOCK_EXPIRED_LEASE.lease_id}']`)).toBeVisible()
  })

  test("expired lease shows 'expired' status text", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_EXPIRED_LEASE.lease_id}']`)
    await expect(row.getByText("expired").first()).toBeVisible()
  })

  test("expired lease does not have a revoke button", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='revoke-btn-${MOCK_EXPIRED_LEASE.lease_id}']`)).not.toBeAttached()
  })
})

// ── RBAC — Store Credential ──────────────────────────────────────────────────

test.describe("vault RBAC — Store Credential", () => {
  test("admin sees Store Credential button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='store-credential-btn']")).toBeVisible()
  })

  test("operator cannot see Store Credential button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    await mockProjectShell(page)
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='store-credential-btn']")).not.toBeVisible()
  })

  test("viewer cannot see Store Credential button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await mockProjectShell(page)
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='store-credential-btn']")).not.toBeVisible()
  })
})

// ── RBAC — Issue Lease ───────────────────────────────────────────────────────

test.describe("vault RBAC — Issue Lease", () => {
  test("admin sees Issue Lease button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='issue-lease-btn']")).toBeVisible()
  })

  test("operator sees Issue Lease button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsOperator(page)
    await mockProjectShell(page)
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='issue-lease-btn']")).toBeVisible()
  })

  test("viewer cannot see Issue Lease button", async ({ page }) => {
    await mockApi(page)
    await mockAuthAsViewer(page)
    await mockProjectShell(page)
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='issue-lease-btn']")).not.toBeVisible()
  })
})

// ── Store Credential panel ───────────────────────────────────────────────────

test.describe("Store Credential panel", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("panel slides open when button clicked", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()

    await expect(page.getByText("Store Encrypted Credential")).toBeVisible({ timeout: 3000 })
    await expect(page.locator("[data-testid='store-credential-panel']")).toBeVisible()
  })

  test("submit is disabled when form is empty", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible()

    await expect(page.locator("[data-testid='store-submit-btn']")).toBeDisabled()
  })

  test("agent chip shows the fixed project agent (no picker)", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    // One project = one agent: the chip is static/read-only, no dropdown.
    await expect(page.locator("[data-testid='store-agent-picker']")).toBeVisible()
    await expect(page.locator("[data-testid='store-agent-picker-input']")).toHaveCount(0)
  })

  test("cred type selector responds to click", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await page.locator("[data-testid='store-cred-type-password']").click()

    await expect(page.locator("[data-testid='store-cred-type-password']")).toHaveClass(/border-teal-400/)
  })

  test("service name validation shows error for invalid chars", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await page.locator("[data-testid='store-service-name']").fill("bad name with spaces")
    await page.locator("[data-testid='store-service-name']").blur()

    await expect(page.getByText(/letters, numbers, hyphens/i)).toBeVisible()
    await expect(page.locator("[data-testid='store-submit-btn']")).toBeDisabled()
  })

  test("secret show/hide toggle works", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()

    const secretInput = page.locator("[data-testid='store-secret-value']")
    await expect(secretInput).toHaveAttribute("type", "password")

    await page.getByRole("button", { name: /show secret/i }).click()
    await expect(secretInput).toHaveAttribute("type", "text")

    await page.getByRole("button", { name: /hide secret/i }).click()
    await expect(secretInput).toHaveAttribute("type", "password")
  })

  test("submit enabled after all required fields filled", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()

    // Agent is pre-filled by project context (one project = one agent).
    await page.locator("[data-testid='store-service-name']").fill("stripe-api")
    await page.locator("[data-testid='store-secret-value']").fill("sk_live_verylongsecretkey123456")

    await expect(page.locator("[data-testid='store-submit-btn']")).toBeEnabled()
  })

  test("successful store shows toast and closes panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()

    // Agent is pre-filled by project context (one project = one agent).
    await page.locator("[data-testid='store-service-name']").fill("stripe-api")
    await page.locator("[data-testid='store-secret-value']").fill("sk_live_verylongsecretkey123456")
    await page.locator("[data-testid='store-submit-btn']").click()

    await expect(page.getByText(/credential stored for stripe-api/i)).toBeVisible({ timeout: 5000 })
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })

  test("cancel button closes panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible()

    await page.locator("[data-testid='store-cancel-btn']").click()
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })

  test("clicking Store Credential again toggles panel closed", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible()

    await page.locator("[data-testid='store-credential-btn']").click()
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })
})

// ── Issue Lease panel ────────────────────────────────────────────────────────

test.describe("Issue Lease panel", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("panel slides open when button clicked", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()

    await expect(page.getByText("Issue Credential Lease")).toBeVisible({ timeout: 3000 })
    await expect(page.locator("[data-testid='issue-lease-panel']")).toBeVisible()
  })

  test("submit disabled when fields empty", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await expect(page.getByText("Issue Credential Lease")).toBeVisible()

    await expect(page.locator("[data-testid='issue-submit-btn']")).toBeDisabled()
  })

  test("all four duration buttons render", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()

    await expect(page.locator("[data-testid='issue-duration-1h']")).toBeVisible()
    await expect(page.locator("[data-testid='issue-duration-8h']")).toBeVisible()
    await expect(page.locator("[data-testid='issue-duration-24h']")).toBeVisible()
    await expect(page.locator("[data-testid='issue-duration-7d']")).toBeVisible()
  })

  test("selecting 24h duration highlights it", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await page.locator("[data-testid='issue-duration-24h']").click()

    await expect(page.locator("[data-testid='issue-duration-24h']")).toHaveClass(/border-teal-400/)
  })

  test("successful issue shows toast and closes panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()

    // Agent is pre-filled by project context (one project = one agent).
    await page.locator("[data-testid='issue-service-name']").fill("stripe-api")
    await page.locator("[data-testid='issue-submit-btn']").click()

    await expect(page.getByText(/lease aaaaaaaa/i)).toBeVisible({ timeout: 5000 })
    await expect(page.locator("[data-testid='issue-lease-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })

  test("cancel button closes panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await expect(page.getByText("Issue Credential Lease")).toBeVisible()

    await page.locator("[data-testid='issue-cancel-btn']").click()
    await expect(page.locator("[data-testid='issue-lease-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })
})

// ── Keyboard shortcuts ────────────────────────────────────────────────────────

test.describe("vault — keyboard shortcuts", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("pressing 's' opens Store Credential panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.keyboard.press("s")
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible({ timeout: 3000 })
  })

  test("pressing 'n' opens Issue Lease panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.keyboard.press("n")
    await expect(page.getByText("Issue Credential Lease")).toBeVisible({ timeout: 3000 })
  })

  test("pressing Escape closes open panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.keyboard.press("s")
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible({ timeout: 3000 })

    await page.keyboard.press("Escape")
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })

  test("'s' while input focused does NOT open store panel", async ({ page }) => {
    await vaultRoute(page, [MOCK_ACTIVE_LEASE])
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    // Open issue panel and focus an input
    await page.locator("[data-testid='issue-lease-btn']").click()
    await page.locator("[data-testid='issue-service-name']").click()
    await expect(page.locator("[data-testid='issue-service-name']")).toBeFocused()

    // 's' typed into the focused input — should NOT open store panel
    await page.keyboard.press("s")
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/)
  })

  test("'n' closes store panel and opens issue panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.keyboard.press("s")
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible()

    await page.keyboard.press("n")
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 2000 })
    await expect(page.getByText("Issue Credential Lease")).toBeVisible({ timeout: 3000 })
  })
})

// ── Credential rail — multiple services ──────────────────────────────────────

test.describe("vault — credential rail multi-service", () => {
  const MULTI_LEASES = [
    { ...MOCK_ACTIVE_LEASE, lease_id: "11111111-1111-1111-1111-111111111111", service_name: "stripe-api" },
    { ...MOCK_ACTIVE_LEASE, lease_id: "22222222-2222-2222-2222-222222222222", service_name: "github-token" },
    { ...MOCK_REVOKED_LEASE, lease_id: "33333333-3333-3333-3333-333333333333", service_name: "stripe-api" },
  ]

  test.beforeEach(async ({ page }) => {
    await vaultRoute(page, MULTI_LEASES)
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/agents/stats**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }) }))
    await page.route("**/api/v1/agents**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [], total: 0 }) }))
    await page.route("**/api/v1/shadow**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) }))
    await page.route("**/api/v1/health**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) }))
  })

  test("both services appear in credential rail", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='service-item-stripe-api']")).toBeVisible()
    await expect(page.locator("[data-testid='service-item-github-token']")).toBeVisible()
  })

  test("selecting stripe-api filters feed — github lease hidden", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='service-item-stripe-api']").click()

    await expect(page.locator("[data-testid='lease-row-11111111-1111-1111-1111-111111111111']")).toBeVisible()
    await expect(page.locator("[data-testid='lease-row-22222222-2222-2222-2222-222222222222']")).not.toBeVisible()
  })

  test("'All services' row resets filter to show all leases", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='service-item-stripe-api']").click()
    await page.locator("[data-testid='service-all']").click()

    await expect(page.locator("[data-testid='lease-row-11111111-1111-1111-1111-111111111111']")).toBeVisible()
    await expect(page.locator("[data-testid='lease-row-22222222-2222-2222-2222-222222222222']")).toBeVisible()
  })
})

// ── Screenshots ───────────────────────────────────────────────────────────────

test.describe("vault — screenshots", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("screenshot: empty vault", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")
    await page.screenshot({ path: "tests/e2e/screenshots/vault-empty.png" })
  })

  test("screenshot: vault with active lease", async ({ page }) => {
    await vaultRoute(page, [MOCK_ACTIVE_LEASE])
    await page.route("**/api/v1/agents/stats**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 1, suspended: 0, quarantined: 0, decommissioned: 0, total: 1 }) }))
    await page.route("**/api/v1/agents**", (route) => {
      const url = route.request().url()
      if (url.includes("/stats")) {
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 1, suspended: 0, quarantined: 0, decommissioned: 0, total: 1 }) })
      } else {
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
          agents: [{ agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "Alice Agent", status: "active", owner_email: "alice@example.com", purpose: "Test", declared_tools: [] }],
          total: 1,
        }) })
      }
    })
    await page.route("**/api/v1/shadow**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) }))
    await page.route("**/api/v1/health**", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) }))

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")
    await page.screenshot({ path: "tests/e2e/screenshots/vault-with-lease.png" })
  })

  test("screenshot: store credential panel open", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible()
    await page.screenshot({ path: "tests/e2e/screenshots/vault-store-panel.png" })
  })

  test("screenshot: issue lease panel open", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await expect(page.getByText("Issue Credential Lease")).toBeVisible()
    await page.screenshot({ path: "tests/e2e/screenshots/vault-issue-panel.png" })
  })
})

// ─────────────────────────────────────────────────────────────────────────────
// Additional test data
// ─────────────────────────────────────────────────────────────────────────────

const NEAR_FUTURE = new Date(Date.now() + 30 * 60_000).toISOString()  // +30 min — expiring soon
const OLDER_ISSUED = new Date(Date.now() - 25 * 3_600_000).toISOString() // -25h ago

// Lease expiring in <1h — triggers "Expiring soon" section + amber urgency dot
const MOCK_EXPIRING_LEASE = {
  lease_id: "eeeeeeee-ffff-0000-1111-222222222222",
  agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  service_name: "stripe-api",
  cred_type: "api_key",
  backend: "static",
  issued_at: new Date(Date.now() - 7 * 3_600_000).toISOString(),
  expires_at: NEAR_FUTURE,
  status: "active",
}

// Alphabetically first service but NOT expiring — used to verify urgency-first sort
const MOCK_ALPHA_LEASE = {
  lease_id: "ffffffff-aaaa-bbbb-cccc-dddddddddddd",
  agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  service_name: "alpha-service",
  cred_type: "api_key",
  backend: "static",
  issued_at: new Date(Date.now() - 30 * 60_000).toISOString(),
  expires_at: new Date(Date.now() + 7 * 3_600_000).toISOString(), // 7h away — NOT expiring soon
  status: "active",
}

// Issued 25h ago and expired — ends up in "Older" section
const MOCK_OLDER_LEASE = {
  lease_id: "00000000-1111-2222-3333-444444444444",
  agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  service_name: "old-service",
  cred_type: "token",
  backend: "static",
  issued_at: OLDER_ISSUED,
  expires_at: new Date(Date.now() - 24 * 3_600_000).toISOString(),
  status: "active",
}

// Shared full-stack setup: vault leases + agents + shadow + health
async function fullSetup(page: MockPage, leases = [MOCK_ACTIVE_LEASE]) {
  await vaultRoute(page, leases)
  await page.route("**/api/v1/agents/stats**", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 2, suspended: 0, quarantined: 0, decommissioned: 0, total: 2 }) })
  )
  await page.route("**/api/v1/agents**", (route) => {
    const url = route.request().url()
    if (url.includes("/stats")) {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 2, suspended: 0, quarantined: 0, decommissioned: 0, total: 2 }) })
    } else {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          agents: [
            { agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "Alice Agent", status: "active", owner_email: "alice@example.com", purpose: "Test", declared_tools: [] },
            { agent_id: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", name: "Bob Agent", status: "active", owner_email: "bob@example.com", purpose: "Test", declared_tools: [] },
          ],
          total: 2,
        }),
      })
    }
  })
  await page.route("**/api/v1/shadow**", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) })
  )
  await page.route("**/api/v1/health**", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) })
  )
}

// ── IssuedCredentialBanner ────────────────────────────────────────────────────

test.describe("vault — IssuedCredentialBanner", () => {
  test.beforeEach(async ({ page }) => {
    await fullSetup(page, [MOCK_ACTIVE_LEASE])
    await mockAuthAsAdmin(page)
  })

  async function issueAndGetBanner(page: Page) {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")
    await page.locator("[data-testid='issue-lease-btn']").click()
    // Agent is pre-filled by project context (one project = one agent).
    await page.locator("[data-testid='issue-service-name']").fill("stripe-api")
    await page.locator("[data-testid='issue-submit-btn']").click()
    return page.locator("[data-testid='issued-credential-banner']")
  }

  test("banner appears after successful lease issue", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })
  })

  test("banner shows issued service name", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })
    await expect(banner.getByText("stripe-api")).toBeVisible()
  })

  test("credential value is masked by default with bullet dots", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })
    // Value is hidden — bullet dot characters (•) visible, not the real value
    await expect(banner.getByText("sk_test_mock_value")).not.toBeVisible()
    await expect(banner.getByRole("button", { name: /reveal/i })).toBeVisible()
  })

  test("Reveal button shows the real value, Hide button masks it again", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })

    await banner.getByRole("button", { name: /reveal/i }).click()
    await expect(banner.getByText("sk_test_mock_value")).toBeVisible()
    await expect(banner.getByRole("button", { name: /hide/i })).toBeVisible()

    await banner.getByRole("button", { name: /hide/i }).click()
    await expect(banner.getByText("sk_test_mock_value")).not.toBeVisible()
  })

  test("Copy button shows 'Copied!' feedback on click", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })

    await banner.getByRole("button", { name: /copy/i }).click()
    await expect(banner.getByText("Copied!")).toBeVisible({ timeout: 3000 })
  })

  test("Dismiss button removes the banner", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })

    await page.locator("[data-testid='issued-credential-banner'] button[aria-label='Dismiss']").click()
    await expect(page.locator("[data-testid='issued-credential-banner']")).not.toBeVisible({ timeout: 3000 })
  })

  test("banner shows 'not shown again' warning text", async ({ page }) => {
    const banner = await issueAndGetBanner(page)
    await expect(banner).toBeVisible({ timeout: 5000 })
    await expect(banner.getByText(/not be shown again/i)).toBeVisible()
  })
})

// ── Feed search ───────────────────────────────────────────────────────────────

test.describe("vault — feed search", () => {
  const SEARCH_LEASES = [
    { ...MOCK_ACTIVE_LEASE, lease_id: "aaaa0001-0000-0000-0000-000000000001", service_name: "stripe-api" },
    { ...MOCK_ACTIVE_LEASE, lease_id: "aaaa0002-0000-0000-0000-000000000002", service_name: "github-token" },
  ]

  test.beforeEach(async ({ page }) => {
    await fullSetup(page, SEARCH_LEASES)
    await mockAuthAsAdmin(page)
  })

  test("feed search input is visible", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")
    await expect(page.locator("[data-testid='feed-search']")).toBeVisible()
  })

  test("searching by service name shows matching leases only", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='feed-search']").fill("stripe")

    await expect(page.locator("[data-testid='lease-row-aaaa0001-0000-0000-0000-000000000001']")).toBeVisible()
    await expect(page.locator("[data-testid='lease-row-aaaa0002-0000-0000-0000-000000000002']")).not.toBeVisible()
  })

  test("searching by agent name shows matching leases only", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    // Both leases belong to "Alice Agent" — search by agent name shows both
    await page.locator("[data-testid='feed-search']").fill("alice")
    await expect(page.locator("[data-testid='lease-row-aaaa0001-0000-0000-0000-000000000001']")).toBeVisible()
    await expect(page.locator("[data-testid='lease-row-aaaa0002-0000-0000-0000-000000000002']")).toBeVisible()
  })

  test("searching by lease ID prefix shows matching lease only", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='feed-search']").fill("aaaa0001")
    await expect(page.locator("[data-testid='lease-row-aaaa0001-0000-0000-0000-000000000001']")).toBeVisible()
    await expect(page.locator("[data-testid='lease-row-aaaa0002-0000-0000-0000-000000000002']")).not.toBeVisible()
  })

  test("no-result search shows 'No leases match' empty state", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='feed-search']").fill("zzz-no-such-service")
    await expect(page.getByText(/no leases match/i)).toBeVisible()
  })

  test("clear search button restores all leases", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='feed-search']").fill("stripe")
    await expect(page.locator("[data-testid='lease-row-aaaa0002-0000-0000-0000-000000000002']")).not.toBeVisible()

    // Click clear (X) button inside search input
    await page.locator("[data-testid='feed-search']").press("Control+a")
    await page.locator("[data-testid='lease-feed'] button[aria-label='Clear search']").click()
    await expect(page.locator("[data-testid='lease-row-aaaa0002-0000-0000-0000-000000000002']")).toBeVisible()
  })

  test("feed search resets when switching service in rail", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    // Type a search in All Services view
    await page.locator("[data-testid='feed-search']").fill("stripe")
    await expect(page.locator("[data-testid='feed-search']")).toHaveValue("stripe")

    // Switch to github-token service — feed component remounts, search clears
    await page.locator("[data-testid='service-item-github-token']").click()
    await expect(page.locator("[data-testid='feed-search']")).toHaveValue("")
  })
})

// ── Truncation warning ────────────────────────────────────────────────────────

test.describe("vault — truncation warning", () => {
  test.beforeEach(async ({ page }) => {
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/shadow**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/health**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) })
    )
    await page.route("**/api/v1/agents**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/agents/stats**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }) })
    )
  })

  test("shows truncation warning when server total > returned leases", async ({ page }) => {
    // Return 1 lease but claim total = 350 on server
    await page.route("**/api/v1/vault**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ leases: [MOCK_ACTIVE_LEASE], total: 350 }),
      })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/showing 1 of 350/i)).toBeVisible()
  })

  test("does NOT show truncation warning when all leases are returned", async ({ page }) => {
    await page.route("**/api/v1/vault**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ leases: [MOCK_ACTIVE_LEASE], total: 1 }),
      })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/showing 1 of/i)).not.toBeVisible()
  })

  test("totalActiveAll badge in All Services shows '≥' prefix when truncated", async ({ page }) => {
    await page.route("**/api/v1/vault**", (route) => {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ leases: [MOCK_ACTIVE_LEASE], total: 350 }),
      })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const allServicesBtn = page.locator("[data-testid='service-all']")
    await expect(allServicesBtn.getByText(/^≥/)).toBeVisible()
  })
})

// ── Rail urgency indicators ───────────────────────────────────────────────────

test.describe("vault — rail urgency indicators", () => {
  test.beforeEach(async ({ page }) => {
    await fullSetup(page, [MOCK_EXPIRING_LEASE, MOCK_ALPHA_LEASE])
    await mockAuthAsAdmin(page)
  })

  test("amber urgency dot appears on service with expiring-soon lease", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const stripeItem = page.locator("[data-testid='service-item-stripe-api']")
    await expect(stripeItem.locator("[aria-label='Expiring soon']")).toBeVisible()
  })

  test("non-expiring service does NOT show amber dot", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const alphaItem = page.locator("[data-testid='service-item-alpha-service']")
    await expect(alphaItem.locator("[aria-label='Expiring soon']")).not.toBeVisible()
  })

  test("expiring service sorts before alphabetically-prior non-expiring service", async ({ page }) => {
    // alpha-service < stripe-api alphabetically, but stripe-api is expiring soon
    // urgency sort must put stripe-api first
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const items = page.locator("[data-testid^='service-item-']")
    const firstItem = items.nth(0)
    await expect(firstItem).toHaveAttribute("data-testid", "service-item-stripe-api")
  })

  test("expiring service active count pill is amber-colored", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const stripeItem = page.locator("[data-testid='service-item-stripe-api']")
    // Pill should have amber background class, not teal
    await expect(stripeItem.locator(".bg-amber-400\\/15")).toBeVisible()
  })
})

// ── Rail — 0-active service shows total count not "0 active" label ─────────

test.describe("vault — rail inactive service label", () => {
  test("service with all-revoked leases shows total count not '0 active'", async ({ page }) => {
    await fullSetup(page, [MOCK_REVOKED_LEASE])
    await mockAuthAsAdmin(page)

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const serviceItem = page.locator("[data-testid='service-item-stripe-api']")
    await expect(serviceItem.getByText("0 active")).not.toBeVisible()
    await expect(serviceItem.getByText("1 total")).toBeVisible()
  })
})

// ── Feed section headers ──────────────────────────────────────────────────────

test.describe("vault — feed section headers", () => {
  test.beforeEach(async ({ page }) => {
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/agents**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/agents/stats**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }) })
    )
    await page.route("**/api/v1/shadow**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/health**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) })
    )
  })

  test("'Expiring soon' section header visible when a lease expires within 1h", async ({ page }) => {
    await page.route("**/api/v1/vault**", (route) => {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: [MOCK_EXPIRING_LEASE], total: 1 }) })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/expiring soon/i)).toBeVisible()
  })

  test("'Active' section header visible for standard active lease (not expiring soon)", async ({ page }) => {
    await page.route("**/api/v1/vault**", (route) => {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: [MOCK_ACTIVE_LEASE], total: 1 }) })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='lease-feed']").getByText("Active").first()).toBeVisible()
  })

  test("'Expired today' section header visible for lease expired within 24h", async ({ page }) => {
    await page.route("**/api/v1/vault**", (route) => {
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: [MOCK_EXPIRED_LEASE], total: 1 }) })
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/expired today/i)).toBeVisible()
  })
})

// ── Older section collapse/expand ────────────────────────────────────────────

test.describe("vault — older section", () => {
  test.beforeEach(async ({ page }) => {
    await fullSetup(page, [MOCK_OLDER_LEASE])
    await mockAuthAsAdmin(page)
  })

  test("'Older' section header is visible and shows count", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.getByText(/older/i).first()).toBeVisible()
    await expect(page.getByText("(1)")).toBeVisible()
  })

  test("older lease row is NOT visible before expanding", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='lease-row-${MOCK_OLDER_LEASE.lease_id}']`)).not.toBeAttached()
  })

  test("clicking 'Older' expands the section and shows lease row", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    // The "Older" toggle button
    await page.getByRole("button", { name: /older/i }).click()
    await expect(page.locator(`[data-testid='lease-row-${MOCK_OLDER_LEASE.lease_id}']`)).toBeVisible({ timeout: 3000 })
  })
})

// ── Revoked lease display ─────────────────────────────────────────────────────

test.describe("vault — revoked lease display", () => {
  test.beforeEach(async ({ page }) => {
    await fullSetup(page, [MOCK_REVOKED_LEASE])
    await mockAuthAsAdmin(page)
  })

  test("revoked lease row renders", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='lease-row-${MOCK_REVOKED_LEASE.lease_id}']`)).toBeVisible()
  })

  test("revoked lease shows 'revoked' status pill", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const row = page.locator(`[data-testid='lease-row-${MOCK_REVOKED_LEASE.lease_id}']`)
    await expect(row.getByText("revoked").first()).toBeVisible()
  })

  test("revoked lease has no revoke button", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator(`[data-testid='revoke-btn-${MOCK_REVOKED_LEASE.lease_id}']`)).not.toBeAttached()
  })
})

// ── Issue panel — validation & autocomplete ───────────────────────────────────

test.describe("vault — issue panel validation and autocomplete", () => {
  test.beforeEach(async ({ page }) => {
    await fullSetup(page, [MOCK_ACTIVE_LEASE])  // stripe-api lease provides autocomplete suggestion
    await mockAuthAsAdmin(page)
  })

  test("invalid service name in issue panel shows validation error", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await page.locator("[data-testid='issue-service-name']").fill("bad name with spaces")
    await page.locator("[data-testid='issue-service-name']").blur()

    await expect(page.getByText(/letters, numbers, hyphens/i)).toBeVisible()
    await expect(page.locator("[data-testid='issue-submit-btn']")).toBeDisabled()
  })

  test("autocomplete suggests existing service when typing partial name", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await page.locator("[data-testid='issue-service-name']").fill("str")

    // Autocomplete dropdown should show "stripe-api" as a suggestion
    await expect(page.getByText("stripe-api").first()).toBeVisible({ timeout: 3000 })
  })

  test("submit is enabled after agent selected and valid service name entered", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    // Agent is pre-filled by project context (one project = one agent).
    await page.locator("[data-testid='issue-service-name']").fill("valid-service")

    await expect(page.locator("[data-testid='issue-submit-btn']")).toBeEnabled()
  })
})

// ── Rail "+" button pre-fills issue panel ─────────────────────────────────────

test.describe("vault — rail issue button pre-fills service", () => {
  test("clicking '+' on service item opens issue panel with service pre-filled", async ({ page }) => {
    await fullSetup(page, [MOCK_ACTIVE_LEASE])
    await mockAuthAsAdmin(page)

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    // Hover to surface the "+" button, then click it
    const serviceItem = page.locator("[data-testid='service-item-stripe-api']")
    await serviceItem.hover()
    await serviceItem.locator("button[aria-label='Issue lease for stripe-api']").click()

    await expect(page.locator("[data-testid='issue-lease-panel']")).toBeVisible()
    await expect(page.locator("[data-testid='issue-service-name']")).toHaveValue("stripe-api")
  })
})

// ── Panel header close button (X icon) ───────────────────────────────────────

test.describe("vault — panel header close button", () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
    await mockAuthAsAdmin(page)
    await mockProjectShell(page)
  })

  test("Store Credential panel X button closes panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='store-credential-btn']").click()
    await expect(page.getByText("Store Encrypted Credential")).toBeVisible()

    await page.locator("[data-testid='store-close-btn']").click()
    await expect(page.locator("[data-testid='store-credential-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })

  test("Issue Lease panel X button closes panel", async ({ page }) => {
    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    await expect(page.getByText("Issue Credential Lease")).toBeVisible()

    await page.locator("[data-testid='issue-lease-panel'] button[aria-label='Close panel']").click()
    await expect(page.locator("[data-testid='issue-lease-panel']")).toHaveAttribute("style", /opacity:\s*0/, { timeout: 3000 })
  })
})

// ── Health strip accuracy ─────────────────────────────────────────────────────

test.describe("vault — health strip accuracy", () => {
  test.beforeEach(async ({ page }) => {
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/agents**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/agents/stats**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }) })
    )
    await page.route("**/api/v1/shadow**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/health**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) })
    )
  })

  test("health strip shows '2 services' when two unique services are present", async ({ page }) => {
    const TWO_SERVICE_LEASES = [
      { ...MOCK_ACTIVE_LEASE, lease_id: "ss000001-0000-0000-0000-000000000001", service_name: "service-a" },
      { ...MOCK_ACTIVE_LEASE, lease_id: "ss000002-0000-0000-0000-000000000002", service_name: "service-b" },
    ]
    await page.route("**/api/v1/vault**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: TWO_SERVICE_LEASES, total: 2 }) })
    )

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const strip = page.locator("[data-testid='vault-health-strip']")
    await expect(strip.getByText("2").first()).toBeVisible()
    await expect(strip.getByText("services")).toBeVisible()
  })

  test("health strip shows correct active lease count", async ({ page }) => {
    const MIXED_LEASES = [
      { ...MOCK_ACTIVE_LEASE, lease_id: "cc000001-0000-0000-0000-000000000001" },   // active
      { ...MOCK_EXPIRED_LEASE, lease_id: "cc000002-0000-0000-0000-000000000002" },   // expired (counts as inactive)
    ]
    await page.route("**/api/v1/vault**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: MIXED_LEASES, total: 2 }) })
    )

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const strip = page.locator("[data-testid='vault-health-strip']")
    await expect(strip.getByText("1", { exact: true })).toBeVisible()
    await expect(strip.getByText("active leases")).toBeVisible()
  })
})

// ── API error handling ────────────────────────────────────────────────────────

test.describe("vault — API error handling", () => {
  test.beforeEach(async ({ page }) => {
    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/agents/stats**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 1, suspended: 0, quarantined: 0, decommissioned: 0, total: 1 }) })
    )
    await page.route("**/api/v1/agents**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        agents: [{ agent_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name: "Alice Agent", status: "active", owner_email: "alice@example.com", purpose: "Test", declared_tools: [] }],
        total: 1,
      }) })
    )
    await page.route("**/api/v1/shadow**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/health**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) })
    )
  })

  test("vault page loads without crash when lease API returns 500", async ({ page }) => {
    const errors: string[] = []
    page.on("pageerror", (err) => errors.push(err.message))

    await page.route("**/api/v1/vault**", (route) =>
      route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "internal server error" }) })
    )

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await expect(page.locator("[data-testid='vault-page']")).toBeVisible()
    await expect(page.locator("[data-testid='lease-feed']")).toBeVisible()
    expect(errors.filter((e) => !e.includes("ResizeObserver"))).toHaveLength(0)
  })

  test("failed lease issue shows error toast without crashing", async ({ page }) => {
    await page.route("**/api/v1/vault**", (route) => {
      const method = route.request().method()
      const url = route.request().url()
      if (method === "POST" && url.includes("/vault/issue")) {
        route.fulfill({ status: 422, contentType: "application/json", body: JSON.stringify({ error: "no credential found for service" }) })
      } else {
        route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: [MOCK_ACTIVE_LEASE], total: 1 }) })
      }
    })

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    await page.locator("[data-testid='issue-lease-btn']").click()
    // Agent is pre-filled by project context (one project = one agent).
    await page.locator("[data-testid='issue-service-name']").fill("stripe-api")
    await page.locator("[data-testid='issue-submit-btn']").click()

    await expect(page.getByText(/no credential found/i)).toBeVisible({ timeout: 5000 })
    await expect(page.locator("[data-testid='vault-page']")).toBeVisible()
  })
})

// ── Refresh button triggers refetch ──────────────────────────────────────────

test.describe("vault — refresh button", () => {
  test("clicking refresh button triggers a new vault leases API call", async ({ page }) => {
    let fetchCount = 0

    await mockAuthAsAdmin(page)
    await page.route("**/api/v1/vault**", (route) => {
      fetchCount++
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ leases: [], total: 0 }) })
    })
    await page.route("**/api/v1/agents**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/agents/stats**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: 0, suspended: 0, quarantined: 0, decommissioned: 0, total: 0 }) })
    )
    await page.route("**/api/v1/shadow**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ shadow_agents: [], total: 0 }) })
    )
    await page.route("**/api/v1/health**", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) })
    )

    await page.goto(projectUrl("/vault"))
    await page.waitForLoadState("networkidle")

    const before = fetchCount
    await page.locator("[data-testid='refresh-btn']").click()
    await page.waitForResponse((r) => r.url().includes("/vault"))

    expect(fetchCount).toBeGreaterThan(before)
  })
})
