/**
 * R36 — unit tests for the CustomerClassifyControl popover.
 *
 * Guarantees:
 *   1. Non-operators render nothing (the backend would 403 the PATCH).
 *   2. Operators get a trigger; selecting "Enterprise" + Save fires
 *      `api.customers.classify` with `{ resolved: true, customer_tier:
 *      "enterprise" }`.
 *   3. The "Unattributed (reset)" option fires `resolved: false`.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { ScopeEntry } from "@/lib/types"

const classifyMock = vi.fn<
  (
    tenantId: string,
    dim: string,
    value: string,
    input: { resolved: boolean; customer_tier: string; display_name?: string },
  ) => Promise<void>
>()
// GOV-3: the control also writes the canonical per-customer tier via
// api.agents.setCustomerTier(agentId, scopeValue, tier).
const setCustomerTierMock = vi.fn<
  (agentId: string, scopeValue: string, tier: string | null) => Promise<void>
>()
vi.mock("@/lib/api", () => ({
  api: {
    customers: {
      classify: (
        tenantId: string,
        dim: string,
        value: string,
        input: {
          resolved: boolean
          customer_tier: string
          display_name?: string
        },
      ) => classifyMock(tenantId, dim, value, input),
    },
    agents: {
      setCustomerTier: (agentId: string, scopeValue: string, tier: string | null) =>
        setCustomerTierMock(agentId, scopeValue, tier),
    },
  },
}))

const useAuthMock = vi.fn(() => ({ isOperator: true }))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => useAuthMock(),
}))

import { CustomerClassifyControl } from "@/components/agent/customer-classify-control"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function makeEntry(opts: Partial<ScopeEntry> = {}): ScopeEntry {
  return {
    value: "acme_corp",
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-06-01T00:00:00Z",
    event_count: 42,
    metadata: {},
    archived_at: null,
    ...opts,
  }
}

beforeEach(() => {
  classifyMock.mockReset()
  classifyMock.mockResolvedValue(undefined)
  setCustomerTierMock.mockReset()
  setCustomerTierMock.mockResolvedValue(undefined)
  useAuthMock.mockReset()
  useAuthMock.mockReturnValue({ isOperator: true })
})

describe("CustomerClassifyControl", () => {
  it("renders nothing for non-operators", () => {
    useAuthMock.mockReturnValue({ isOperator: false })
    render(
      wrap(
        <CustomerClassifyControl
          tenantId="tenant-1"
          agentId="agent-1"
          dimension="account_id"
          entry={makeEntry()}
        />,
      ),
    )
    expect(
      screen.queryByTestId("customer-classify-trigger-acme_corp"),
    ).not.toBeInTheDocument()
  })

  it("classifies as enterprise with resolved=true", async () => {
    render(
      wrap(
        <CustomerClassifyControl
          tenantId="tenant-1"
          agentId="agent-1"
          dimension="account_id"
          entry={makeEntry()}
        />,
      ),
    )

    fireEvent.click(
      screen.getByTestId("customer-classify-trigger-acme_corp"),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customer-classify-tier")).toBeInTheDocument()
    })

    fireEvent.change(screen.getByTestId("customer-classify-tier"), {
      target: { value: "enterprise" },
    })
    fireEvent.click(screen.getByTestId("customer-classify-save"))

    await waitFor(() => {
      expect(classifyMock).toHaveBeenCalledWith(
        "tenant-1",
        "account_id",
        "acme_corp",
        expect.objectContaining({
          resolved: true,
          customer_tier: "enterprise",
        }),
      )
    })
    // GOV-3: resolved tier is also written to the canonical per-customer endpoint.
    await waitFor(() => {
      expect(setCustomerTierMock).toHaveBeenCalledWith(
        "agent-1",
        "acme_corp",
        "enterprise",
      )
    })
  })

  it("resets to unattributed with resolved=false", async () => {
    render(
      wrap(
        <CustomerClassifyControl
          tenantId="tenant-1"
          agentId="agent-1"
          dimension="account_id"
          entry={makeEntry({ metadata: { resolved: true, customer_tier: "paying" } })}
        />,
      ),
    )

    fireEvent.click(
      screen.getByTestId("customer-classify-trigger-acme_corp"),
    )
    await waitFor(() => {
      expect(screen.getByTestId("customer-classify-tier")).toBeInTheDocument()
    })

    fireEvent.change(screen.getByTestId("customer-classify-tier"), {
      target: { value: "unattributed" },
    })
    fireEvent.click(screen.getByTestId("customer-classify-save"))

    await waitFor(() => {
      expect(classifyMock).toHaveBeenCalledWith(
        "tenant-1",
        "account_id",
        "acme_corp",
        expect.objectContaining({ resolved: false }),
      )
    })
    // GOV-3: unattributed clears the canonical per-customer tier (null).
    await waitFor(() => {
      expect(setCustomerTierMock).toHaveBeenCalledWith("agent-1", "acme_corp", null)
    })
  })
})
