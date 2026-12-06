/**
 * M4 — Tenant › Settings › API Keys (tenant-wide `adminKeys` surface).
 *
 * Guarantees:
 *   1. The inventory lists keys with Active / Revoked status.
 *   2. Minting POSTs {email, role, label} and reveals the plaintext once.
 *   3. Revoke lives in the row's ⋯ menu (UX-55) and only fires after
 *      confirmation.
 *   4. The role picker never offers a role above the caller's.
 */
import { render, screen, waitFor, fireEvent, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { ApiKeyRecord } from "@/lib/types"

const listMock = vi.fn<() => Promise<{ keys: ApiKeyRecord[]; total: number }>>()
const createMock = vi.fn()
const revokeMock = vi.fn()
const rotateMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    adminKeys: {
      list: () => listMock(),
      create: (body: unknown) => createMock(body),
      revoke: (id: string) => revokeMock(id),
      rotate: (id: string) => rotateMock(id),
    },
  },
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

import {
  TenantApiKeysManager,
  mintableRoles,
} from "@/app/(dashboard)/tenant/settings/api-keys/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const BASE: Omit<ApiKeyRecord, "id" | "revoked_at"> = {
  tenant_id: "tenant-abc",
  email: "ci@acme.io",
  role: "operator",
  created_by: "admin@acme.io",
  created_at: "2026-09-01T00:00:00Z",
  last_used_at: null,
  label: "CI pipeline",
}

const KEYS: ApiKeyRecord[] = [
  { ...BASE, id: "11111111-aaaa-bbbb-cccc-000000000001", revoked_at: null },
  { ...BASE, id: "22222222-aaaa-bbbb-cccc-000000000002", revoked_at: "2026-09-02T00:00:00Z" },
]

afterEach(() => {
  listMock.mockReset()
  createMock.mockReset()
  revokeMock.mockReset()
  rotateMock.mockReset()
})

describe("mintableRoles", () => {
  it("caps at the caller's role", () => {
    expect(mintableRoles("admin")).toEqual(["viewer", "operator", "admin"])
    expect(mintableRoles("superadmin")).toContain("superadmin")
    expect(mintableRoles("owner")).not.toContain("superadmin")
    expect(mintableRoles(undefined)).toEqual(["viewer"])
  })
})

describe("TenantApiKeysManager", () => {
  it("lists keys with Active / Revoked status and only offers actions on live keys", async () => {
    listMock.mockResolvedValue({ keys: KEYS, total: 2 })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))

    await waitFor(() => expect(screen.getByTestId("tenant-api-keys-table")).toBeInTheDocument())
    // Revoked keys are hidden by default (O-2) — reveal them to assert both statuses.
    fireEvent.click(screen.getByTestId("tenant-api-keys-show-revoked"))
    const statuses = screen.getAllByTestId("tenant-api-key-status")
    expect(statuses.map((s) => s.getAttribute("data-status"))).toEqual(["active", "revoked"])
    // Live key: a row menu with Rotate + (destructive) Revoke. Revoked key: none.
    expect(screen.queryByTestId(`tenant-api-key-menu-${KEYS[1].id}`)).toBeNull()
    fireEvent.click(screen.getByTestId(`tenant-api-key-menu-${KEYS[0].id}`))
    expect(screen.getByTestId(`tenant-api-key-rotate-${KEYS[0].id}`)).toBeInTheDocument()
    const revoke = screen.getByTestId(`tenant-api-key-revoke-${KEYS[0].id}`)
    expect(revoke).toHaveAttribute("data-variant", "destructive")
  })

  it("shows the empty state when there are no keys", async () => {
    listMock.mockResolvedValue({ keys: [], total: 0 })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))
    expect(await screen.findByTestId("tenant-api-keys-empty")).toBeInTheDocument()
  })

  it("mints a key and reveals the plaintext once", async () => {
    listMock.mockResolvedValue({ keys: [], total: 0 })
    createMock.mockResolvedValue({
      ...BASE,
      id: "33333333-aaaa-bbbb-cccc-000000000003",
      revoked_at: null,
      plaintext_key: "ak_live_secret_123",
    })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))
    await screen.findByTestId("tenant-api-keys-empty")

    fireEvent.click(screen.getByTestId("tenant-api-key-mint"))
    const dialog = await screen.findByTestId("tenant-api-key-mint-dialog")
    // Role picker is capped at the caller's role.
    const roleSelect = within(dialog).getByTestId("tenant-api-key-role") as HTMLSelectElement
    expect(Array.from(roleSelect.options).map((o) => o.value)).toEqual(["viewer", "operator", "admin"])

    fireEvent.change(within(dialog).getByTestId("tenant-api-key-label"), {
      target: { value: "CI pipeline" },
    })
    fireEvent.click(within(dialog).getByTestId("tenant-api-key-mint-submit"))

    await waitFor(() => expect(createMock).toHaveBeenCalledTimes(1))
    expect(createMock.mock.calls[0][0]).toEqual({
      email: "admin@acme.io",
      role: "operator",
      label: "CI pipeline",
    })
    expect(await screen.findByTestId("tenant-api-key-plaintext")).toHaveTextContent(
      "ak_live_secret_123",
    )
  })

  it("O-2: hides revoked keys by default behind a 'Show revoked' toggle", async () => {
    listMock.mockResolvedValue({ keys: KEYS, total: 2 })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))

    await waitFor(() => expect(screen.getByTestId("tenant-api-keys-table")).toBeInTheDocument())
    // Only the active key's row renders by default.
    expect(screen.getByTestId(`tenant-api-key-row-${KEYS[0].id}`)).toBeInTheDocument()
    expect(screen.queryByTestId(`tenant-api-key-row-${KEYS[1].id}`)).toBeNull()

    const toggle = screen.getByTestId("tenant-api-keys-show-revoked")
    expect(toggle).toHaveTextContent("Show revoked (1)")

    fireEvent.click(toggle)
    expect(screen.getByTestId(`tenant-api-key-row-${KEYS[1].id}`)).toBeInTheDocument()
    expect(screen.getByTestId("tenant-api-keys-show-revoked")).toHaveTextContent("Hide revoked")
  })

  it("revokes only after confirmation", async () => {
    listMock.mockResolvedValue({ keys: KEYS, total: 2 })
    revokeMock.mockResolvedValue({ id: KEYS[0].id, revoked: true, revoked_at: "2026-09-30T00:00:00Z" })
    render(wrap(<TenantApiKeysManager callerEmail="admin@acme.io" callerRole="admin" />))

    fireEvent.click(await screen.findByTestId(`tenant-api-key-menu-${KEYS[0].id}`))
    fireEvent.click(await screen.findByTestId(`tenant-api-key-revoke-${KEYS[0].id}`))
    expect(revokeMock).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByTestId("tenant-api-key-confirm"))
    await waitFor(() => expect(revokeMock).toHaveBeenCalledWith(KEYS[0].id))
  })
})
