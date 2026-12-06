/**
 * DATA-4 — ScopeErrorBoundary discriminates a contract-drift (ResponseShapeError)
 * from a generic failure, and retry invalidates the query cache.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { describe, expect, it, vi } from "vitest"

import { ScopeErrorBoundary } from "@/components/scope-error-boundary"
import { ResponseShapeError } from "@/lib/errors"

function wrap(node: ReactNode, qc = new QueryClient()): ReactNode {
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

describe("ScopeErrorBoundary", () => {
  it("renders the generic failure state for an ordinary error", () => {
    render(wrap(<ScopeErrorBoundary error={new Error("boom")} reset={vi.fn()} scopeLabel="Workspace" />))
    const el = screen.getByTestId("scope-error-boundary")
    expect(el).toHaveAttribute("data-shape-error", "false")
    expect(screen.getByText("This view failed to render.")).toBeInTheDocument()
    expect(screen.getByText("boom")).toBeInTheDocument()
  })

  it("renders the distinct 'data format changed' state for a ResponseShapeError", () => {
    render(
      wrap(
        <ScopeErrorBoundary
          error={new ResponseShapeError("bad shape", "/revisions")}
          reset={vi.fn()}
          scopeLabel="Project"
        />,
      ),
    )
    const el = screen.getByTestId("scope-error-boundary")
    expect(el).toHaveAttribute("data-shape-error", "true")
    expect(screen.getByText("This data didn't match the expected shape.")).toBeInTheDocument()
  })

  it("retry invalidates queries and calls reset", () => {
    const qc = new QueryClient()
    const invalidate = vi.spyOn(qc, "invalidateQueries").mockResolvedValue(undefined)
    const reset = vi.fn()
    render(wrap(<ScopeErrorBoundary error={new Error("x")} reset={reset} scopeLabel="Tenant" />, qc))
    fireEvent.click(screen.getByText("Retry this view"))
    expect(invalidate).toHaveBeenCalled()
    expect(reset).toHaveBeenCalled()
  })
})
