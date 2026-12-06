/**
 * SEC-9 — AuditKeysInventory rendering + rotate flow.
 *
 * Guarantees:
 *   1. The fetched integrity-signing key inventory renders as a table with
 *      Active / Rotated status derived from `rotated_at`.
 *   2. The section is unmistakably the INTEGRITY signing keys (not masking).
 *   3. The rotate button is gated behind a confirm dialog, and confirming
 *      calls the rotate API + invalidates.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { AuditIntegrityKey } from "@/lib/types"

const listMock = vi.fn<(tenantId: string) => Promise<AuditIntegrityKey[]>>()
const rotateMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    auditKeys: {
      listIntegrityKeys: (tenantId: string) => listMock(tenantId),
      rotateIntegrityKey: (tenantId: string) => rotateMock(tenantId),
    },
  },
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

import { AuditKeysInventory } from "@/app/(dashboard)/tenant/settings/audit-keys/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const KEYS: AuditIntegrityKey[] = [
  {
    key_id: "key-active-000000000000",
    public_key_pem: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
    created_at: "2026-07-01T00:00:00Z",
    rotated_at: null,
  },
  {
    key_id: "key-rotated-11111111111",
    public_key_pem: "-----BEGIN PUBLIC KEY-----\nBBBB\n-----END PUBLIC KEY-----",
    created_at: "2026-06-01T00:00:00Z",
    rotated_at: "2026-07-01T00:00:00Z",
  },
]

describe("AuditKeysInventory", () => {
  afterEach(() => {
    listMock.mockReset()
    rotateMock.mockReset()
  })

  it("renders the integrity signing key inventory with Active/Rotated status", async () => {
    listMock.mockResolvedValue(KEYS)
    render(wrap(<AuditKeysInventory tenantId="tenant-abc" />))

    await waitFor(() => expect(screen.getByTestId("audit-keys-table")).toBeInTheDocument())

    // Unmistakably the INTEGRITY signing keys, not the masking keys.
    expect(screen.getByText(/Audit integrity signing keys/i)).toBeInTheDocument()

    const statuses = screen.getAllByTestId("audit-key-status")
    expect(statuses).toHaveLength(2)
    expect(statuses[0]).toHaveAttribute("data-status", "active")
    expect(statuses[1]).toHaveAttribute("data-status", "rotated")

    expect(screen.getByTestId("audit-keys-active-count").textContent).toContain("1")
  })

  it("rotates only after confirming in the dialog", async () => {
    listMock.mockResolvedValue(KEYS)
    rotateMock.mockResolvedValue({
      rotated_count: 1,
      rotated_at: "2026-07-11T00:00:00Z",
      new_key_id: "key-new",
      note: "rotated",
    })
    render(wrap(<AuditKeysInventory tenantId="tenant-abc" />))

    await screen.findByTestId("audit-keys-table")

    // Opening the trigger must NOT rotate yet.
    fireEvent.click(screen.getByTestId("audit-key-rotate"))
    expect(rotateMock).not.toHaveBeenCalled()

    fireEvent.click(await screen.findByTestId("audit-key-rotate-confirm"))
    await waitFor(() => expect(rotateMock).toHaveBeenCalledWith("tenant-abc"))
  })

  it("renders an empty state when no keys exist", async () => {
    listMock.mockResolvedValue([])
    render(wrap(<AuditKeysInventory tenantId="tenant-abc" />))

    await waitFor(() => expect(screen.getByTestId("audit-keys-empty")).toBeInTheDocument())
    expect(screen.queryByTestId("audit-keys-table")).toBeNull()
  })
})
