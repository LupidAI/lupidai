/**
 * VG-09b-P2-S5 — unit tests for the DlpConfigControl popover.
 *
 * Guarantees:
 *   1. Non-admins render nothing (the backend would 403 the PUT).
 *   2. Agent-level mode (no scopeValue): setting EMAIL=block + Save PUTs a
 *      config whose `per_kind` contains only EMAIL (KINDs left at "inherit" are
 *      omitted) via `api.agents.setDlp`.
 *   3. Per-customer mode (scopeValue present): Clear PUTs `null` via
 *      `api.agents.setDlpScope`.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { DlpConfig, DlpConfigView } from "@/lib/types"

const dlpMock = vi.fn<(id: string) => Promise<DlpConfigView>>()
const dlpScopeMock =
  vi.fn<(id: string, scope: string) => Promise<DlpConfigView>>()
const setDlpMock =
  vi.fn<(id: string, body: DlpConfig | null) => Promise<DlpConfigView>>()
const setDlpScopeMock =
  vi.fn<
    (id: string, scope: string, body: DlpConfig | null) => Promise<DlpConfigView>
  >()

vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      dlp: (id: string) => dlpMock(id),
      dlpScope: (id: string, scope: string) => dlpScopeMock(id, scope),
      setDlp: (id: string, body: DlpConfig | null) => setDlpMock(id, body),
      setDlpScope: (id: string, scope: string, body: DlpConfig | null) =>
        setDlpScopeMock(id, scope, body),
    },
  },
}))

import { DlpConfigControl } from "@/components/agent/dlp-config-control"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  dlpMock.mockReset()
  dlpScopeMock.mockReset()
  setDlpMock.mockReset()
  setDlpScopeMock.mockReset()
  dlpMock.mockResolvedValue({ config: null })
  dlpScopeMock.mockResolvedValue({
    config: {
      per_kind: { EMAIL: "block" },
      min_severity: null,
      custom_regex: [],
    },
  })
  setDlpMock.mockResolvedValue({ config: null })
  setDlpScopeMock.mockResolvedValue({ config: null })
})

describe("DlpConfigControl", () => {
  it("renders nothing for non-admins", () => {
    render(wrap(<DlpConfigControl agentId="agent-1" isAdmin={false} />))
    expect(
      screen.queryByTestId("dlp-config-trigger-agent"),
    ).not.toBeInTheDocument()
  })

  it("agent-level: EMAIL=block + Save PUTs only EMAIL in per_kind", async () => {
    render(wrap(<DlpConfigControl agentId="agent-1" isAdmin />))

    fireEvent.click(screen.getByTestId("dlp-config-trigger-agent"))

    await waitFor(() => {
      expect(screen.getByTestId("dlp-kind-select-EMAIL")).toBeInTheDocument()
    })

    fireEvent.change(screen.getByTestId("dlp-kind-select-EMAIL"), {
      target: { value: "block" },
    })
    fireEvent.click(screen.getByTestId("dlp-config-save"))

    await waitFor(() => {
      expect(setDlpMock).toHaveBeenCalledWith("agent-1", {
        per_kind: { EMAIL: "block" },
        min_severity: null,
        custom_regex: [],
      })
    })
  })

  it("per-customer: Clear PUTs null to the scoped route", async () => {
    render(
      wrap(
        <DlpConfigControl agentId="agent-1" scopeValue="acme.com" isAdmin />,
      ),
    )

    fireEvent.click(screen.getByTestId("dlp-config-trigger-acme.com"))

    await waitFor(() => {
      expect(screen.getByTestId("dlp-config-clear")).toBeEnabled()
    })

    fireEvent.click(screen.getByTestId("dlp-config-clear"))

    await waitFor(() => {
      expect(setDlpScopeMock).toHaveBeenCalledWith("agent-1", "acme.com", null)
    })
  })
})
