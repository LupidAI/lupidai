/**
 * W5P-T1 — `fetchLiveAgentSchema` + `useSchemaDimensions` per-agent path.
 *
 * An agent without a live identity schema must resolve to "no schema" WITHOUT
 * requesting `/schema?live=true` (whose 404 the browser logs as a console
 * error). The history endpoint (always 200) decides whether the live read is
 * worth making.
 */
import { renderHook, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { ApiStatusError } from "@/lib/errors"

const historyMock = vi.fn()
const schemaMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      schemaHistory: (...a: unknown[]) => historyMock(...a),
      schema: (...a: unknown[]) => schemaMock(...a),
    },
    tenant: { schemaDimensions: vi.fn() },
  },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ user: { tenant_id: "t-1" }, isLoading: false, isAuthenticated: true }),
}))

import { fetchLiveAgentSchema, useSchemaDimensions } from "../use-schema-dimensions"

const LIVE_SCHEMA = {
  tenant_id: "t-1",
  agent_id: "agent-1",
  version: 2,
  definition: {
    dimensions: [{ name: "customer_id", cedar: { enum: ["acme", "globex"] }, pii: "hash" }],
  },
  scoping_dimension: "customer_id",
  created_at: "2026-01-01T00:00:00Z",
  applied_at: "2026-01-01T00:00:00Z",
  retired_at: null,
}

function entry(overrides: Record<string, unknown> = {}) {
  return {
    version: 1,
    created_at: "2026-01-01T00:00:00Z",
    applied_at: "2026-01-01T00:00:00Z",
    retired_at: null,
    ...overrides,
  }
}

beforeEach(() => {
  vi.clearAllMocks()
})

describe("fetchLiveAgentSchema", () => {
  it("returns null without a live read when the agent has no schema history", async () => {
    historyMock.mockResolvedValue({ entries: [] })
    await expect(fetchLiveAgentSchema("agent-1")).resolves.toBeNull()
    expect(historyMock).toHaveBeenCalledWith("agent-1")
    expect(schemaMock).not.toHaveBeenCalled()
  })

  it("returns null without a live read when every row is retired or pending", async () => {
    historyMock.mockResolvedValue({
      entries: [
        entry({ version: 2, applied_at: null }),
        entry({ version: 1, retired_at: "2026-01-02T00:00:00Z" }),
      ],
    })
    await expect(fetchLiveAgentSchema("agent-1")).resolves.toBeNull()
    expect(schemaMock).not.toHaveBeenCalled()
  })

  it("reads the live schema when the history shows a live row", async () => {
    historyMock.mockResolvedValue({ entries: [entry({ version: 2 })] })
    schemaMock.mockResolvedValue(LIVE_SCHEMA)
    await expect(fetchLiveAgentSchema("agent-1")).resolves.toEqual(LIVE_SCHEMA)
    expect(schemaMock).toHaveBeenCalledWith("agent-1")
  })

  it("still reads the live schema when the history page is full (live row may be past it)", async () => {
    historyMock.mockResolvedValue({
      entries: Array.from({ length: 20 }, (_, i) => entry({ version: 40 - i, applied_at: null })),
    })
    schemaMock.mockResolvedValue(LIVE_SCHEMA)
    await expect(fetchLiveAgentSchema("agent-1")).resolves.toEqual(LIVE_SCHEMA)
  })

  it("falls back to the live read when history fails, mapping 404 to null", async () => {
    historyMock.mockRejectedValue(new Error("boom"))
    schemaMock.mockRejectedValue(new ApiStatusError("not found", 404, null))
    await expect(fetchLiveAgentSchema("agent-1")).resolves.toBeNull()
    expect(schemaMock).toHaveBeenCalled()
  })

  it("propagates non-404 errors from the live read", async () => {
    historyMock.mockResolvedValue({ entries: [entry()] })
    schemaMock.mockRejectedValue(new ApiStatusError("server error", 500, null))
    await expect(fetchLiveAgentSchema("agent-1")).rejects.toThrow("server error")
  })
})

describe("useSchemaDimensions — per-agent scope", () => {
  function wrapper({ children }: { children: ReactNode }) {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  }

  it("reports an empty vocabulary (not an error) for an agent without a schema", async () => {
    historyMock.mockResolvedValue({ entries: [] })
    const { result } = renderHook(() => useSchemaDimensions("agent-1"), { wrapper })
    await waitFor(() => expect(result.current.isLoading).toBe(false))
    expect(result.current).toEqual({ dimensions: [], isLoading: false, isError: false })
    expect(schemaMock).not.toHaveBeenCalled()
  })

  it("projects the live schema's dimensions", async () => {
    historyMock.mockResolvedValue({ entries: [entry({ version: 2 })] })
    schemaMock.mockResolvedValue(LIVE_SCHEMA)
    const { result } = renderHook(() => useSchemaDimensions("agent-1"), { wrapper })
    await waitFor(() => expect(result.current.dimensions?.length).toBe(1))
    expect(result.current.dimensions?.[0]).toEqual({
      key: "customer_id",
      label: "Customer Id",
      values: ["acme", "globex"],
      pii_mode: "masked",
    })
  })
})
