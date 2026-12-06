/**
 * W2P-T6 / W6-T1 — a failed load must not read as "No one on the team / 0".
 */
import { fireEvent, render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import type { Operator } from "@/lib/types"
import { OperatorsTable } from "@/components/tenant/operators-table"

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

const OP: Operator = {
  operator_id: "op-1",
  tenant_id: "tenant-1",
  email: "owner@example.com",
  full_name: "Owner Example",
  role: "admin",
  is_active: true,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
}

const IDP_DOWN = {
  title: "Can't reach the identity provider",
  description: "People can still sign in. Retry, or check Platform → Identity provider.",
  details: "Can't reach the identity provider",
}

describe("Team card error state", () => {
  it("renders an ErrorState with Retry instead of the empty state", () => {
    const onRetry = vi.fn()
    render(<OperatorsTable users={null} operators={[]} error={IDP_DOWN} onRetry={onRetry} />)
    const err = screen.getByTestId("operators-table-error")
    expect(err).toHaveTextContent("Can't reach the identity provider")
    expect(err).toHaveTextContent("People can still sign in.")
    expect(screen.queryByTestId("operators-table-empty")).toBeNull()
    expect(screen.queryByText(/0 people/)).toBeNull()
    expect(screen.getByText("Unavailable")).toBeInTheDocument()
    // Raw message lives in the collapsed Details disclosure.
    expect(screen.getByTestId("error-state-details")).toHaveTextContent(
      "Can't reach the identity provider",
    )
    fireEvent.click(screen.getByTestId("error-state-retry"))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it("defaults the title when none is given", () => {
    render(<OperatorsTable users={null} error={{ description: "x" }} />)
    expect(screen.getByTestId("operators-table-error")).toHaveTextContent("Couldn't load your team")
  })

  it("falls back to Lupid's records, labelled, with a Retry, when only the directory failed", () => {
    const onRetry = vi.fn()
    render(<OperatorsTable users={null} operators={[OP]} error={IDP_DOWN} onRetry={onRetry} />)
    expect(screen.getByTestId("operator-row")).toBeInTheDocument()
    expect(screen.queryByTestId("operators-table-error")).toBeNull()
    expect(screen.getByText("1 person in Lupid's records")).toBeInTheDocument()
    expect(screen.getByTestId("operators-table-partial")).toHaveTextContent("may be incomplete")
    fireEvent.click(screen.getByTestId("operators-table-retry"))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it("says grants couldn't be loaded, instead of a 'no grants' em-dash per row", () => {
    const onRetry = vi.fn()
    render(
      <OperatorsTable
        users={[
          { user_id: "u1", email: "a@example.com", full_name: "A Person", role: "admin" },
          { user_id: "u2", email: "b@example.com", full_name: "B Person", role: "viewer" },
        ]}
        operators={[]}
        grantsError
        onRetry={onRetry}
      />,
    )
    expect(screen.getAllByTestId("operator-row")).toHaveLength(2)
    expect(screen.queryByTestId("operator-grants-empty")).toBeNull()
    expect(screen.getByTestId("operators-table-grants-error")).toHaveTextContent(
      "Access grants couldn't be loaded.",
    )
    expect(screen.getByText("2 people can sign in")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("operators-table-grants-retry"))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  it("keeps the em-dash for people with no grants when the records loaded", () => {
    render(
      <OperatorsTable
        users={[{ user_id: "u1", email: "a@example.com", full_name: "A Person", role: "admin" }]}
        operators={[]}
      />,
    )
    expect(screen.getByTestId("operator-grants-empty")).toHaveTextContent("—")
    expect(screen.queryByTestId("operators-table-grants-error")).toBeNull()
  })

  it("keeps the loading copy while loading, error or not", () => {
    render(<OperatorsTable users={null} isLoading error={{ description: "x" }} />)
    expect(screen.queryByTestId("operators-table-error")).toBeNull()
    expect(screen.getByText("Loading your team…")).toBeInTheDocument()
  })

  it("keeps the genuine empty state when nothing failed", () => {
    render(<OperatorsTable users={[]} />)
    expect(screen.getByTestId("operators-table-empty")).toHaveTextContent("No one on the team yet.")
    expect(screen.getByText("0 people can sign in")).toBeInTheDocument()
  })
})
