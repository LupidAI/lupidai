/**
 * W6-T5 — Plan & usage, tenant API keys, audit keys, security keys and
 * end-user tiers (UX-60, UX-61, UX-55, UX-17, UX-23).
 *
 * Guarantees:
 *   1. Plan: one agent count (the quota endpoint), no duplicate rollup, the
 *      tier shown once, unlimited quotas read "Unlimited" with no bar.
 *   2. No false "requires Admin" flash while auth is still loading
 *      (API keys, End-user tiers) — tested with a delayed auth mock.
 *   3. No false "unsupported browser" flash for security keys on the server
 *      render / hydration pass.
 *   4. Audit keys: a missing approval key is a danger callout with a primary
 *      "Create approval key"; >1 active signing key gets a warn note; no
 *      backend error codes in copy.
 *   5. API keys: system-managed keys group separately (collapsed), rows lead
 *      with friendly labels (UUID in a tooltip), owning agents resolve to
 *      linked names, keys expiring inside 7 days get a warn chip, and
 *      revoking a system key carries an extra warning.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { renderToString } from "react-dom/server"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { ApiKeyRecord, AuditIntegrityKey, TenantQuota } from "@/lib/types"

// ── Mocks ──────────────────────────────────────────────────────────────────

const quotaGet = vi.fn<() => Promise<TenantQuota>>()
const workspacesList = vi.fn()
const adminKeysList = vi.fn<() => Promise<{ keys: ApiKeyRecord[]; total: number }>>()
const agentGetById = vi.fn()
const devicesList = vi.fn()
const userTiersGet = vi.fn()
const approvalKeysList = vi.fn()
const integrityKeysList = vi.fn<() => Promise<AuditIntegrityKey[]>>()
const webauthnList = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    tenantQuota: { get: () => quotaGet() },
    workspaces: { list: (...a: unknown[]) => workspacesList(...a) },
    adminKeys: {
      list: () => adminKeysList(),
      create: vi.fn(),
      revoke: vi.fn(),
      rotate: vi.fn(),
    },
    agents: { getById: (id: string) => agentGetById(id) },
    devices: { list: () => devicesList() },
    userTiers: { get: (id: string) => userTiersGet(id), put: vi.fn() },
    approvalKeys: { list: (id: string) => approvalKeysList(id), current: vi.fn(), mint: vi.fn() },
    auditKeys: {
      listIntegrityKeys: () => integrityKeysList(),
      rotateIntegrityKey: vi.fn(),
    },
    webauthn: {
      listCredentials: () => webauthnList(),
      registerBegin: vi.fn(),
      registerFinish: vi.fn(),
      revokeCredential: vi.fn(),
    },
  },
}))

type AuthMock = {
  user: { email: string; role: string; tenant_id: string } | null
  isAdmin: boolean
  isLoading: boolean
}
let authState: AuthMock = { user: null, isAdmin: false, isLoading: true }
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => authState }))
vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "t1" } }, status: "authenticated" }),
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import PlanPage from "@/app/(dashboard)/tenant/settings/plan/page"
import ApiKeysPage, {
  TenantApiKeysManager,
  classifyKey,
  expiryInfo,
} from "@/app/(dashboard)/tenant/settings/api-keys/page"
import UserTiersPage from "@/app/(dashboard)/tenant/settings/user-tiers/page"
import {
  ApprovalKeyCard,
  AuditKeysInventory,
} from "@/app/(dashboard)/tenant/settings/audit-keys/page"
import { WebauthnKeys } from "@/components/settings/webauthn-keys"

function client(): QueryClient {
  return new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
}

function wrap(children: ReactNode, qc: QueryClient = client()): ReactNode {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const ADMIN: AuthMock = {
  user: { email: "admin@acme.io", role: "admin", tenant_id: "t1" },
  isAdmin: true,
  isLoading: false,
}
const VIEWER: AuthMock = {
  user: { email: "viewer@acme.io", role: "viewer", tenant_id: "t1" },
  isAdmin: false,
  isLoading: false,
}
const LOADING: AuthMock = { user: null, isAdmin: false, isLoading: true }

beforeEach(() => {
  authState = LOADING
  adminKeysList.mockResolvedValue({ keys: [], total: 0 })
  userTiersGet.mockResolvedValue({ user_tier_vocab: ["free", "paying"] })
  agentGetById.mockRejectedValue(new Error("not found"))
  devicesList.mockResolvedValue({ devices: [], total: 0 })
})

afterEach(() => {
  vi.clearAllMocks()
})

// ── 1. Plan & usage ────────────────────────────────────────────────────────

const QUOTA: TenantQuota = {
  tenant_id: "t1",
  tier: "enterprise",
  effective_limits: {
    max_agents: null,
    max_operators: null,
    max_api_keys: 10,
    max_mcp_servers: null,
    max_workspaces: null,
    max_projects_per_workspace: null,
    audit_retention_days: 2555,
  },
  usage: { agents: 2, operators: 0, api_keys: 6, mcp_servers: 0 },
}

describe("Plan & usage page", () => {
  it("uses the quota endpoint as the one agent count and shows the tier once", async () => {
    quotaGet.mockResolvedValue(QUOTA)
    // 5 projects — the old rollup would have claimed 5 agents.
    workspacesList.mockResolvedValue({
      workspaces: [{ project_count: 3 }, { project_count: 2 }],
    })
    render(wrap(<PlanPage />))

    const agents = await screen.findByTestId("tenant-quota-dim-agents")
    expect(within(agents).getByTestId("tenant-quota-used")).toHaveTextContent("2")
    await waitFor(() =>
      expect(
        within(screen.getByTestId("tenant-quota-dim-projects")).getByTestId("tenant-quota-used"),
      ).toHaveTextContent("5"),
    )
    expect(
      within(screen.getByTestId("tenant-quota-dim-workspaces")).getByTestId("tenant-quota-used"),
    ).toHaveTextContent("2")

    // The duplicate rollup and the separate "Current plan" card are gone.
    expect(screen.queryByText(/usage rollup/i)).toBeNull()
    expect(screen.queryByTestId("tenant-plan-usage-card")).toBeNull()
    expect(screen.queryByTestId("tenant-plan-tier-card")).toBeNull()
    expect(screen.getAllByText("Enterprise")).toHaveLength(1)
    expect(screen.getByTestId("tenant-quota-tier")).toHaveTextContent("Enterprise")

    // Exactly one "Agents" count on the page.
    expect(screen.getAllByText("Agents")).toHaveLength(1)
  })

  it("renders unlimited quotas as Unlimited with no bar, and real limits with one", async () => {
    quotaGet.mockResolvedValue(QUOTA)
    workspacesList.mockResolvedValue({ workspaces: [] })
    render(wrap(<PlanPage />))

    const agents = await screen.findByTestId("tenant-quota-dim-agents")
    expect(agents).toHaveTextContent("Unlimited")
    expect(within(agents).queryByTestId("tenant-quota-bar")).toBeNull()
    const keys = screen.getByTestId("tenant-quota-dim-api-keys")
    expect(keys).toHaveTextContent("of 10")
    expect(within(keys).getByTestId("tenant-quota-bar")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-quota-retention")).toHaveTextContent("7 years")
  })

  it("cross-links to the Billing page", async () => {
    quotaGet.mockResolvedValue(QUOTA)
    workspacesList.mockResolvedValue({ workspaces: [] })
    render(wrap(<PlanPage />))
    expect(screen.getByTestId("tenant-plan-billing-link")).toHaveAttribute("href", "/tenant/billing")
  })
})

// ── 2. No false "requires Admin" flash ─────────────────────────────────────

describe("auth-loading gates (delayed auth mock)", () => {
  it("API keys: no admin-only message while auth loads; Admin then sees the manager", async () => {
    authState = LOADING
    const qc = client()
    const { rerender } = render(wrap(<ApiKeysPage />, qc))
    expect(screen.queryByTestId("tenant-api-keys-admin-only")).toBeNull()
    expect(screen.getByTestId("tenant-api-keys-auth-loading")).toBeInTheDocument()

    authState = ADMIN
    rerender(wrap(<ApiKeysPage />, qc))
    expect(await screen.findByTestId("tenant-api-keys-section")).toBeInTheDocument()
    expect(screen.queryByTestId("tenant-api-keys-admin-only")).toBeNull()
  })

  it("API keys: a resolved non-admin gets the locked state", () => {
    authState = VIEWER
    render(wrap(<ApiKeysPage />))
    expect(screen.getByTestId("tenant-api-keys-admin-only")).toHaveTextContent(/Admin access required/)
    expect(adminKeysList).not.toHaveBeenCalled()
  })

  it("End-user tiers: no admin-only message while auth loads; Admin then sees the editor", async () => {
    authState = LOADING
    const qc = client()
    const { rerender } = render(wrap(<UserTiersPage />, qc))
    expect(screen.queryByTestId("user-tiers-admin-only")).toBeNull()
    expect(screen.getByTestId("user-tiers-auth-loading")).toBeInTheDocument()
    expect(userTiersGet).not.toHaveBeenCalled()

    authState = ADMIN
    rerender(wrap(<UserTiersPage />, qc))
    expect(await screen.findByTestId("user-tiers-row-paying")).toBeInTheDocument()
    expect(screen.queryByTestId("user-tiers-admin-only")).toBeNull()
    expect(screen.getByText("Plans or tiers your customers' end users belong to.")).toBeInTheDocument()
  })

  it("End-user tiers: a resolved non-admin gets the locked state", () => {
    authState = VIEWER
    render(wrap(<UserTiersPage />))
    expect(screen.getByTestId("user-tiers-admin-only")).toBeInTheDocument()
  })

  it("Approval key: no Create button while auth loads", async () => {
    authState = LOADING
    approvalKeysList.mockResolvedValue({ keys: [], total: 0 })
    render(wrap(<ApprovalKeyCard tenantId="t1" />))
    await screen.findByTestId("approval-key-empty")
    expect(screen.queryByTestId("approval-key-mint")).toBeNull()
  })
})

// ── 3. Security keys: no false "unsupported" flash ─────────────────────────

describe("Security keys support check", () => {
  const original = (window as { PublicKeyCredential?: unknown }).PublicKeyCredential

  afterEach(() => {
    ;(window as { PublicKeyCredential?: unknown }).PublicKeyCredential = original
  })

  it("does not render the unsupported banner on the server / hydration pass", () => {
    webauthnList.mockResolvedValue({ credentials: [] })
    // Even in a browser without WebAuthn, the first (server) paint says nothing.
    delete (window as { PublicKeyCredential?: unknown }).PublicKeyCredential
    const html = renderToString(wrap(<WebauthnKeys />))
    expect(html).not.toContain("webauthn-unsupported")
    expect(html).toContain('data-support="unknown"')
  })

  it("shows the banner only once the client check really says unsupported", async () => {
    webauthnList.mockResolvedValue({ credentials: [] })
    delete (window as { PublicKeyCredential?: unknown }).PublicKeyCredential
    render(wrap(<WebauthnKeys />))
    expect(await screen.findByTestId("webauthn-unsupported")).toBeInTheDocument()
    expect(screen.getByTestId("webauthn-add-key-btn")).toBeDisabled()
  })

  it("shows no banner in a supporting browser", async () => {
    webauthnList.mockResolvedValue({ credentials: [] })
    ;(window as { PublicKeyCredential?: unknown }).PublicKeyCredential = function PublicKeyCredential() {}
    Object.defineProperty(navigator, "credentials", { value: {}, configurable: true })
    render(wrap(<WebauthnKeys />))
    await waitFor(() =>
      expect(screen.getByTestId("webauthn-add-key-btn")).toHaveAttribute("data-support", "supported"),
    )
    expect(screen.queryByTestId("webauthn-unsupported")).toBeNull()
  })

  it("asks before removing a security key", async () => {
    webauthnList.mockResolvedValue({
      credentials: [
        {
          credential_pk: "cred-1234567890",
          label: "YubiKey",
          transports: ["usb"],
          sign_count: 3,
          created_at: "2026-11-01T00:00:00Z",
          last_used_at: null,
        },
      ],
    })
    render(wrap(<WebauthnKeys />))
    fireEvent.click(await screen.findByTestId("webauthn-revoke-btn"))
    expect(await screen.findByTestId("webauthn-revoke-dialog")).toHaveTextContent("YubiKey")
  })
})

// ── 4. Audit keys ──────────────────────────────────────────────────────────

describe("Audit keys", () => {
  it("a missing approval key is a danger callout with a primary Create action", async () => {
    authState = ADMIN
    approvalKeysList.mockResolvedValue({ keys: [], total: 0 })
    render(wrap(<ApprovalKeyCard tenantId="t1" />))
    const callout = await screen.findByTestId("approval-key-empty")
    expect(callout).toHaveAttribute("role", "alert")
    expect(callout).toHaveTextContent(
      "Revision approvals are blocked until you create an approval key",
    )
    const create = within(callout).getByTestId("approval-key-mint")
    expect(create).toHaveTextContent("Create approval key")
    // No backend error codes in copy.
    expect(document.body.textContent).not.toMatch(/approval_key_missing/)
  })

  it("non-admins are told who can create the key", async () => {
    authState = VIEWER
    approvalKeysList.mockResolvedValue({ keys: [], total: 0 })
    render(wrap(<ApprovalKeyCard tenantId="t1" />))
    const callout = await screen.findByTestId("approval-key-empty")
    expect(callout).toHaveTextContent(/Ask a tenant Admin/)
    expect(screen.queryByTestId("approval-key-mint")).toBeNull()
  })

  it("flags more than one active signing key", async () => {
    integrityKeysList.mockResolvedValue([
      { key_id: "k-a", public_key_pem: "", created_at: "2026-11-01T00:00:00Z", rotated_at: null },
      { key_id: "k-b", public_key_pem: "", created_at: "2026-11-02T00:00:00Z", rotated_at: null },
    ])
    render(wrap(<AuditKeysInventory tenantId="t1" />))
    expect(await screen.findByTestId("audit-keys-multiple-active")).toHaveTextContent(
      "Unexpected: multiple active signing keys",
    )
  })

  it("a single active signing key shows no warning", async () => {
    integrityKeysList.mockResolvedValue([
      { key_id: "k-a", public_key_pem: "", created_at: "2026-11-01T00:00:00Z", rotated_at: null },
    ])
    render(wrap(<AuditKeysInventory tenantId="t1" />))
    await screen.findByTestId("audit-keys-table")
    expect(screen.queryByTestId("audit-keys-multiple-active")).toBeNull()
  })
})

// ── 5. Tenant API keys ─────────────────────────────────────────────────────

const AGENT_ID = "7cad6a4c-a3e3-48b8-b5bd-8c67db72fcf4"
const DEVICE_ID = "1a3032ba-85c1-4e17-b7e1-f076e82ce1b5"
const DAY = 86_400_000

function key(over: Partial<ApiKeyRecord> & { id: string }): ApiKeyRecord {
  return {
    tenant_id: "t1",
    email: "ci@acme.io",
    role: "operator",
    created_by: "admin@acme.io",
    created_at: "2026-11-01T00:00:00Z",
    revoked_at: null,
    last_used_at: null,
    ...over,
  }
}

describe("classifyKey / expiryInfo", () => {
  it("recognises platform-minted keys", () => {
    expect(classifyKey(key({ id: "a", label: `engine-audit:${AGENT_ID}` }))).toMatchObject({
      kind: "engine",
      title: "Engine audit key",
      agentId: AGENT_ID,
    })
    expect(classifyKey(key({ id: "b", label: `device:${DEVICE_ID}`, agent_scope: AGENT_ID }))).toMatchObject({
      kind: "device",
      deviceId: DEVICE_ID,
      agentId: AGENT_ID,
    })
    expect(classifyKey(key({ id: "c", label: "device · ux-laptop" }))).toMatchObject({
      kind: "device",
      deviceName: "ux-laptop",
    })
    expect(classifyKey(key({ id: "d", label: "sdk:my-agent" }))).toMatchObject({
      kind: "sdk",
      agentName: "my-agent",
    })
    expect(classifyKey(key({ id: "e", label: "CI pipeline" }))).toMatchObject({
      kind: "integration",
      title: "CI pipeline",
    })
    expect(classifyKey(key({ id: "f", email: "device@agentum.local" })).kind).toBe("device")
  })

  it("formats expiry relatively and warns inside 7 days", () => {
    const now = Date.parse("2026-11-19T00:00:00Z")
    expect(expiryInfo(null, now)).toEqual({ text: "Never", soon: false, expired: false })
    expect(expiryInfo(new Date(now + 3 * DAY).toISOString(), now)).toMatchObject({
      text: "In 3 days",
      soon: true,
    })
    expect(expiryInfo(new Date(now + 30 * DAY).toISOString(), now)).toMatchObject({ soon: false })
    expect(expiryInfo(new Date(now - 2 * DAY).toISOString(), now)).toMatchObject({
      text: "Expired 2 days ago",
      expired: true,
    })
  })
})

describe("TenantApiKeysManager grouping", () => {
  const soon = new Date(Date.now() + 3 * DAY).toISOString()
  const KEYS: ApiKeyRecord[] = [
    key({ id: "11111111-0000-0000-0000-000000000001", label: "CI pipeline", expires_at: soon }),
    key({
      id: "22222222-0000-0000-0000-000000000002",
      email: "engine-audit@agentum.local",
      label: `engine-audit:${AGENT_ID}`,
      agent_scope: AGENT_ID,
    }),
  ]

  it("splits integration and system keys, with friendly labels and resolved names", async () => {
    adminKeysList.mockResolvedValue({ keys: KEYS, total: 2 })
    agentGetById.mockResolvedValue({
      agent_id: AGENT_ID,
      name: "device:r06-host",
      workspace_id: "ws1",
      project_id: "p1",
    })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))

    const integration = await screen.findByTestId("tenant-api-keys-table")
    expect(within(integration).getByTestId(`tenant-api-key-row-${KEYS[0].id}`)).toBeInTheDocument()
    expect(within(integration).queryByTestId(`tenant-api-key-row-${KEYS[1].id}`)).toBeNull()
    expect(within(integration).getByTestId("tenant-api-key-expiry-warn")).toHaveTextContent("Expires soon")

    // System keys sit in their own group, collapsed by default.
    const system = screen.getByTestId("tenant-api-keys-system")
    expect(system).toHaveAttribute("data-state", "closed")
    const sysRow = within(screen.getByTestId("tenant-api-keys-system-table")).getByTestId(
      `tenant-api-key-row-${KEYS[1].id}`,
    )
    // Friendly label, never the raw label/UUID as the title.
    expect(within(sysRow).getByTestId("tenant-api-key-title")).toHaveTextContent("Engine audit key")
    expect(within(sysRow).getByTestId("tenant-api-key-title")).not.toHaveTextContent(AGENT_ID)
    // The owning agent resolves to a linked name (device agents show the hostname).
    await waitFor(() =>
      expect(within(sysRow).getByTestId("tenant-api-key-agent")).toHaveTextContent("r06-host"),
    )
    expect(
      within(within(sysRow).getByTestId("tenant-api-key-agent")).getByTestId("entity-link-label"),
    ).toHaveAttribute("href", `/agents/${AGENT_ID}`)
  })

  it("revoking a system key shows the system-key warning", async () => {
    adminKeysList.mockResolvedValue({ keys: KEYS, total: 2 })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))
    await screen.findByTestId("tenant-api-keys-system-table")

    fireEvent.click(screen.getByTestId(`tenant-api-key-menu-${KEYS[1].id}`))
    fireEvent.click(await screen.findByTestId(`tenant-api-key-revoke-${KEYS[1].id}`))
    expect(await screen.findByTestId("tenant-api-key-system-warning")).toHaveTextContent(
      /system-managed engine key/,
    )
    await act(async () => {
      fireEvent.click(screen.getByText("Cancel"))
    })

    // An integration key has no such warning.
    fireEvent.click(screen.getByTestId(`tenant-api-key-menu-${KEYS[0].id}`))
    fireEvent.click(await screen.findByTestId(`tenant-api-key-revoke-${KEYS[0].id}`))
    await screen.findByTestId("tenant-api-key-confirm-dialog")
    expect(screen.queryByTestId("tenant-api-key-system-warning")).toBeNull()
  })

  it("shows an inline empty state when only system keys exist", async () => {
    adminKeysList.mockResolvedValue({ keys: [KEYS[1]], total: 1 })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))
    expect(await screen.findByTestId("tenant-api-keys-integration-empty")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-api-keys-system-table")).toBeInTheDocument()
  })
})
