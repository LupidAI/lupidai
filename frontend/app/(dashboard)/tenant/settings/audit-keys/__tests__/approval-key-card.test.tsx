/**
 * W2P-T6 — ApprovalKeyCard only calls `/approval-keys/current` (for the
 * fingerprint) once the key list shows an active key. With no key that
 * endpoint answers 404, which the browser logs as a console error on every
 * visit, so the "missing" state must come from the list alone.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { ApprovalKey } from "@/lib/types"

const listMock = vi.fn()
const currentMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    approvalKeys: {
      list: (id: string) => listMock(id),
      current: (id: string) => currentMock(id),
      mint: vi.fn(),
    },
  },
}))
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => ({ isAdmin: true }) }))
vi.mock("next-auth/react", () => ({ useSession: () => ({ data: null, status: "authenticated" }) }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { ApprovalKeyCard } from "@/app/(dashboard)/tenant/settings/audit-keys/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const ACTIVE: ApprovalKey = {
  key_id: "abcdef12-0000-0000-0000-000000000000",
  tenant_id: "t1",
  public_key_hex: "00",
  kms_key_id: "kms",
  status: "active",
  created_at: "2026-07-01T00:00:00Z",
  rotated_at: null,
  revoked_at: null,
}

afterEach(() => {
  listMock.mockReset()
  currentMock.mockReset()
})

describe("ApprovalKeyCard", () => {
  it("shows the missing state without calling /current when there is no key", async () => {
    listMock.mockResolvedValue({ keys: [], total: 0 })
    render(wrap(<ApprovalKeyCard tenantId="t1" />))
    await waitFor(() => expect(screen.getByTestId("approval-key-empty")).toBeInTheDocument())
    expect(currentMock).not.toHaveBeenCalled()
  })

  it("fetches the fingerprint once the list shows an active key", async () => {
    listMock.mockResolvedValue({ keys: [ACTIVE], total: 1 })
    currentMock.mockResolvedValue({
      key_id: ACTIVE.key_id,
      public_key_hex: "00",
      fingerprint_hex: "a7b3c9d2",
      created_at: ACTIVE.created_at,
      attestation_class: "client_attested",
    })
    render(wrap(<ApprovalKeyCard tenantId="t1" />))
    await waitFor(() => expect(screen.getByText("a7b3c9d2")).toBeInTheDocument())
    expect(currentMock).toHaveBeenCalledWith("t1")
    expect(screen.getByTestId("approval-key-id")).toHaveTextContent("abcdef12")
  })
})
