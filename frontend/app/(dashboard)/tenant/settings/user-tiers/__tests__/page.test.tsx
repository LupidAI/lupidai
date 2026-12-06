/**
 * SURF-6 — end-user tier vocabulary editor. Seeds from the server, adds/dedups/
 * removes, saves the full set, and blocks non-admins.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const getMock = vi.fn()
const putMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    userTiers: {
      get: (...a: unknown[]) => getMock(...a),
      put: (...a: unknown[]) => putMock(...a),
    },
  },
}))
const useAuthMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => useAuthMock() }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import UserTiersPage from "../page"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

beforeEach(() => {
  getMock.mockReset()
  putMock.mockReset()
  useAuthMock.mockReset()
  useAuthMock.mockReturnValue({ user: { tenant_id: "t1" }, isAdmin: true })
  getMock.mockResolvedValue({ user_tier_vocab: ["free", "enterprise"] })
  putMock.mockResolvedValue({ user_tier_vocab: ["free", "enterprise", "paying"] })
})

describe("UserTiersPage", () => {
  it("seeds the list from the server", async () => {
    render(wrap(<UserTiersPage />))
    expect(await screen.findByTestId("user-tiers-row-free")).toBeInTheDocument()
    expect(screen.getByTestId("user-tiers-row-enterprise")).toBeInTheDocument()
  })

  it("adds a normalized tier then saves the full set", async () => {
    render(wrap(<UserTiersPage />))
    await screen.findByTestId("user-tiers-row-free")
    fireEvent.change(screen.getByTestId("user-tiers-add-input"), {
      target: { value: "  Paying  " },
    })
    fireEvent.click(screen.getByTestId("user-tiers-add"))
    expect(await screen.findByTestId("user-tiers-row-paying")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("user-tiers-save"))
    await waitFor(() =>
      expect(putMock).toHaveBeenCalledWith("t1", ["free", "enterprise", "paying"]),
    )
  })

  it("removes a tier", async () => {
    render(wrap(<UserTiersPage />))
    fireEvent.click(await screen.findByTestId("user-tiers-remove-free"))
    await waitFor(() =>
      expect(screen.queryByTestId("user-tiers-row-free")).not.toBeInTheDocument(),
    )
  })

  it("blocks non-admins", () => {
    useAuthMock.mockReturnValue({ user: { tenant_id: "t1" }, isAdmin: false })
    render(wrap(<UserTiersPage />))
    expect(screen.getByTestId("user-tiers-admin-only")).toBeInTheDocument()
  })
})
