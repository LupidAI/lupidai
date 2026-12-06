/**
 * LOG-FE2 — the governed Customer + Tier cell on the project Sessions table.
 *
 * Verifies the two spec guarantees:
 *   1. A session carrying `customer` + `tier` renders the customer identity
 *      plus a tier pill labelled with the governed tier.
 *   2. A session with neither renders an em-dash and no pill.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import type { Session } from "@/lib/types"
import { SessionCustomerCell } from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/sessions/page"

function makeSession(opts: Partial<Session> = {}): Session {
  return {
    session_id: "sess-1",
    agent_id: "agent-1",
    jwt_jti: "jti-1",
    started_at: "2026-01-01T00:00:00Z",
    status: "active",
    ...opts,
  }
}

describe("SessionCustomerCell", () => {
  it("renders the governed customer and an enterprise tier pill", () => {
    render(
      <SessionCustomerCell
        session={makeSession({ customer: "lupid.ai", tier: "enterprise" })}
      />,
    )

    expect(screen.getByText("lupid.ai")).toBeInTheDocument()
    const pill = screen.getByTestId("session-tier-pill")
    expect(pill).toHaveTextContent("enterprise")
    expect(pill).toHaveAttribute("title", "Tier: enterprise")
  })

  it("renders an em-dash and no pill when neither customer nor tier is present", () => {
    render(<SessionCustomerCell session={makeSession()} />)

    expect(screen.getByTestId("session-customer-cell")).toHaveTextContent("—")
    expect(screen.queryByTestId("session-tier-pill")).not.toBeInTheDocument()
  })

  it("renders the customer without a pill when only the customer is present", () => {
    render(<SessionCustomerCell session={makeSession({ customer: "acme.com" })} />)

    expect(screen.getByText("acme.com")).toBeInTheDocument()
    expect(screen.queryByTestId("session-tier-pill")).not.toBeInTheDocument()
  })
})
