/**
 * SCHEMA-CONSOLE-AUTHORING — unit tests for the console "Add schema" dialog.
 *
 * Guarantees:
 *   1. Renders a YAML textarea when open.
 *   2. Invalid YAML surfaces a parse error and disables Validate/Install
 *      (no API call fires).
 *   3. Valid YAML → Validate posts the PARSED object (not the raw string) to
 *      api.agents.validateSchema and renders the result.
 *   4. Install success routes the response through handleProposalOutcome.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const validateMock = vi.fn<(id: string, def: unknown) => Promise<unknown>>()
const installMock = vi.fn<(id: string, def: unknown, opts?: unknown) => Promise<unknown>>()
vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      validateSchema: (id: string, def: unknown) => validateMock(id, def),
      installSchema: (id: string, def: unknown, opts?: unknown) => installMock(id, def, opts),
    },
  },
}))

const handleProposalOutcomeMock = vi.fn()
vi.mock("@/hooks/use-proposal-outcome-toast", () => ({
  handleProposalOutcome: (raw: unknown, opts: unknown) => handleProposalOutcomeMock(raw, opts),
}))

vi.mock("sonner", () => ({
  toast: { error: vi.fn(), warning: vi.fn(), success: vi.fn(), info: vi.fn() },
}))

import { InstallSchemaDialog } from "@/components/install-schema-dialog"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function renderDialog() {
  return render(
    wrap(
      <InstallSchemaDialog
        agentId="agent-1"
        wsId="ws-1"
        pId="p-1"
        open
        onOpenChange={() => {}}
      />,
    ),
  )
}

beforeEach(() => {
  validateMock.mockReset()
  validateMock.mockResolvedValue({ valid: true, schema_errors: [], policy_diagnostics: [] })
  installMock.mockReset()
  installMock.mockResolvedValue({ outcome: "applied_live", revision_id: "rev-1", version: 1 })
  handleProposalOutcomeMock.mockReset()
})

describe("InstallSchemaDialog", () => {
  it("renders a YAML textarea when open", () => {
    renderDialog()
    expect(screen.getByTestId("install-schema-dialog")).toBeInTheDocument()
    expect(screen.getByTestId("install-schema-textarea")).toBeInTheDocument()
  })

  it("shows a parse error for invalid YAML and does not call the API", () => {
    renderDialog()
    fireEvent.change(screen.getByTestId("install-schema-textarea"), {
      target: { value: "{[}" },
    })
    expect(screen.getByTestId("install-schema-parse-error")).toBeInTheDocument()
    // Buttons are disabled when the definition can't parse → clicking is a no-op.
    fireEvent.click(screen.getByTestId("install-schema-validate"))
    fireEvent.click(screen.getByTestId("install-schema-submit"))
    expect(validateMock).not.toHaveBeenCalled()
    expect(installMock).not.toHaveBeenCalled()
  })

  it("validates the PARSED object, not the raw string", async () => {
    renderDialog()
    fireEvent.change(screen.getByTestId("install-schema-textarea"), {
      target: { value: "version: 1\ndimensions: []\n" },
    })
    fireEvent.click(screen.getByTestId("install-schema-validate"))
    await waitFor(() => expect(validateMock).toHaveBeenCalledTimes(1))
    expect(validateMock).toHaveBeenCalledWith("agent-1", { version: 1, dimensions: [] })
    expect(await screen.findByTestId("install-schema-validation")).toBeInTheDocument()
  })

  it("routes a successful install through handleProposalOutcome", async () => {
    renderDialog()
    fireEvent.change(screen.getByTestId("install-schema-textarea"), {
      target: { value: "version: 1\ndimensions: []\n" },
    })
    fireEvent.click(screen.getByTestId("install-schema-submit"))
    await waitFor(() => expect(installMock).toHaveBeenCalledTimes(1))
    expect(installMock).toHaveBeenCalledWith("agent-1", { version: 1, dimensions: [] }, {
      allow_data_loss: false,
    })
    await waitFor(() => expect(handleProposalOutcomeMock).toHaveBeenCalledTimes(1))
    expect(handleProposalOutcomeMock.mock.calls[0][0]).toEqual({
      outcome: "applied_live",
      revision_id: "rev-1",
      version: 1,
    })
  })
})
