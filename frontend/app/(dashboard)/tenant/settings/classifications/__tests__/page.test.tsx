/**
 * Data classifications page (UX-46 / UX-17, plan W4-T7).
 *
 * Asserts the built-in detectors are shown as always-on chips, that the
 * "Start from example" chips pre-fill the editor, that the empty state has a
 * CTA, that deleting a rule goes through the confirm dialog, and that a
 * loading auth shows a skeleton rather than an error.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const listMock = vi.fn()
const createMock = vi.fn()
const updateMock = vi.fn()
const deleteMock = vi.fn()
const testMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    tenantClassifications: {
      list: (...a: unknown[]) => listMock(...a),
      create: (...a: unknown[]) => createMock(...a),
      update: (...a: unknown[]) => updateMock(...a),
      delete: (...a: unknown[]) => deleteMock(...a),
      test: (...a: unknown[]) => testMock(...a),
    },
  },
}))

const useAuthMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => useAuthMock() }))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

import DataClassificationsPage from "../page"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

const RULE = {
  id: "r1",
  tenant_id: "t1",
  label: "PHI:MRN",
  pattern: "\\bMRN-\\d{8}\\b",
  field_paths: [],
  sensitivity: "phi",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-02T00:00:00Z",
}

const ADMIN = { user: { tenant_id: "t1" }, role: "admin", isAdmin: true, isLoading: false }

beforeEach(() => {
  listMock.mockReset()
  createMock.mockReset()
  updateMock.mockReset()
  deleteMock.mockReset()
  testMock.mockReset()
  useAuthMock.mockReset()
  useAuthMock.mockReturnValue(ADMIN)
  listMock.mockResolvedValue({ classifications: [RULE] })
  deleteMock.mockResolvedValue({ ok: true })
})

describe("DataClassificationsPage", () => {
  it("renders the page header, rule count and the built-in detector chips", async () => {
    render(wrap(<DataClassificationsPage />))
    expect(await screen.findByTestId("classifications-rules")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Data classifications")
    expect(screen.getByTestId("classifications-rule-count")).toHaveTextContent("1 rule")

    const builtins = screen.getByTestId("classifications-builtin-detectors")
    for (const id of ["email", "ssn", "credit_card", "phone"]) {
      expect(screen.getByTestId(`classifications-builtin-${id}`)).toHaveTextContent("Always on")
    }
    expect(builtins).toHaveTextContent("Email")
    expect(builtins).toHaveTextContent("SSN")
    expect(builtins).toHaveTextContent("Credit card")
    expect(builtins).toHaveTextContent("Phone")

    // The explainer appears once (no duplicated paragraph).
    expect(document.body.textContent?.match(/strongest sensitivity wins/g)?.length ?? 0).toBe(1)
  })

  it("'Start from example' chips pre-fill the editor", async () => {
    render(wrap(<DataClassificationsPage />))
    await screen.findByTestId("classifications-examples")

    fireEvent.click(screen.getByTestId("classifications-example-mrn"))
    const label = await screen.findByTestId("classifications-editor-label")
    expect(label).toHaveValue("PHI:MRN")
    expect(screen.getByTestId("classifications-editor-pattern")).toHaveValue("\\bMRN-\\d{8}\\b")
    expect(screen.getByTestId("classifications-editor")).toHaveTextContent(/Started from an example/)
  })

  it("'Add rule' opens an empty editor", async () => {
    render(wrap(<DataClassificationsPage />))
    fireEvent.click(await screen.findByTestId("classifications-add-btn"))
    expect(await screen.findByTestId("classifications-editor-label")).toHaveValue("")
  })

  it("empty state offers a CTA that opens the editor", async () => {
    listMock.mockResolvedValue({ classifications: [] })
    render(wrap(<DataClassificationsPage />))
    const empty = await screen.findByTestId("classifications-empty")
    expect(empty).toHaveTextContent("No custom rules yet")
    expect(screen.queryByTestId("classifications-rule-count")).not.toBeInTheDocument()

    fireEvent.click(screen.getByTestId("classifications-empty-example"))
    expect(await screen.findByTestId("classifications-editor-label")).toHaveValue("PHI:MRN")
  })

  it("deleting a rule requires confirmation", async () => {
    render(wrap(<DataClassificationsPage />))
    fireEvent.click(await screen.findByTestId("classifications-delete-r1"))

    const dlg = await screen.findByTestId("classifications-delete-dialog")
    expect(dlg).toHaveTextContent("Delete classification rule?")
    expect(dlg).toHaveTextContent("PHI:MRN")
    expect(deleteMock).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId("classifications-delete-dialog-confirm"))
    await waitFor(() => expect(deleteMock).toHaveBeenCalledWith("t1", "r1"))
  })

  it("shows a skeleton while auth is loading and never fetches early (UX-17)", async () => {
    useAuthMock.mockReturnValue({ user: null, role: null, isAdmin: false, isLoading: true })
    const { rerender } = render(wrap(<DataClassificationsPage />))
    expect(screen.getByTestId("classifications-loading")).toBeInTheDocument()
    expect(screen.queryByText(/No tenant context/)).not.toBeInTheDocument()
    expect(listMock).not.toHaveBeenCalled()

    useAuthMock.mockReturnValue(ADMIN)
    rerender(wrap(<DataClassificationsPage />))
    expect(await screen.findByTestId("classifications-rules")).toBeInTheDocument()
  })

  it("viewers see the rules but no add / example actions", async () => {
    useAuthMock.mockReturnValue({ user: { tenant_id: "t1" }, role: "viewer", isAdmin: false, isLoading: false })
    render(wrap(<DataClassificationsPage />))
    expect(await screen.findByTestId("classifications-rules")).toBeInTheDocument()
    expect(screen.queryByTestId("classifications-add-btn")).not.toBeInTheDocument()
    expect(screen.queryByTestId("classifications-examples")).not.toBeInTheDocument()
  })
})
