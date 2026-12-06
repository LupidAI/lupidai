/**
 * W6-T1 — the tenant-overview "Team" card (`OperatorsTable`).
 *
 *   1. Rows and the count come from the identity-provider directory (the Team
 *      page's source); Lupid's operator records only add grants (by email).
 *   2. LOG-FE2 — grants render as compact, humanised chips with the full
 *      scope in the tooltip; no grants → em-dash.
 *   3. "Manage team →" links to the Team page; overflow links there too.
 */
import { render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import type { Operator } from "@/lib/types"
import { OperatorsTable, type TeamUser } from "@/components/tenant/operators-table"

// next/link → plain anchor so the CTA doesn't need the router.
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

function makeOperator(opts: Partial<Operator> = {}): Operator {
  return {
    operator_id: "op-1",
    tenant_id: "tenant-1",
    email: "owner@example.com",
    full_name: "Owner Example",
    role: "admin",
    is_active: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...opts,
  }
}

function makeUser(opts: Partial<TeamUser> = {}): TeamUser {
  return {
    user_id: "u-1",
    email: "owner@example.com",
    full_name: "Owner Example",
    role: "admin",
    is_active: true,
    ...opts,
  }
}

describe("Team card (OperatorsTable)", () => {
  it("is titled Team, counts the directory, and links to the Team page", () => {
    render(
      <OperatorsTable
        users={[makeUser(), makeUser({ user_id: "u-2", email: "b@example.com", full_name: "Bea" })]}
        operators={[]}
      />,
    )
    const card = screen.getByTestId("dashboard-card-operators-table")
    expect(card).toHaveTextContent("Team")
    expect(card).toHaveTextContent("2 people can sign in")
    const cta = screen.getByTestId("operators-table-cta")
    expect(cta).toHaveAttribute("href", "/tenant/operators")
    expect(cta).toHaveTextContent("Manage team")
    expect(screen.getAllByTestId("operator-row")).toHaveLength(2)
  })

  it("lists directory people even without a Lupid record, and joins grants by email", () => {
    render(
      <OperatorsTable
        users={[
          makeUser({ user_id: "u-1", email: "Owner@Example.com" }),
          makeUser({ user_id: "u-2", email: "new@example.com", full_name: "New Person", role: "viewer" }),
        ]}
        operators={[
          makeOperator({
            email: "owner@example.com",
            grants: [{ role: "TenantOwner", scope_kind: "tenant", scope_id: null }],
          }),
        ]}
      />,
    )
    const rows = screen.getAllByTestId("operator-row")
    expect(rows).toHaveLength(2)
    const newRow = rows.find((r) => r.getAttribute("data-operator-id") === "u-2")!
    expect(newRow).toHaveTextContent("New Person")
    expect(within(newRow).getByTestId("operator-role-pill")).toHaveTextContent("Viewer")
    expect(within(newRow).getByTestId("operator-grants-empty")).toBeInTheDocument()
    const ownerRow = rows.find((r) => r.getAttribute("data-operator-id") === "u-1")!
    expect(within(ownerRow).getAllByTestId("operator-grant-chip")).toHaveLength(1)
  })

  it("renders one humanised chip per grant with a short scope id and the full scope in the tooltip", () => {
    render(
      <OperatorsTable
        users={[makeUser()]}
        operators={[
          makeOperator({
            grants: [
              { role: "TenantOwner", scope_kind: "tenant", scope_id: null },
              {
                role: "ProjectAdmin",
                scope_kind: "project",
                scope_id: "ae598df9-1111-2222-3333-444455556666",
              },
            ],
          }),
        ]}
      />,
    )

    const row = screen.getByTestId("operator-row")
    const chips = within(row).getAllByTestId("operator-grant-chip")
    expect(chips).toHaveLength(2)
    expect(chips[0]).toHaveTextContent("Tenant owner · Tenant")
    expect(chips[1]).toHaveTextContent("Project admin · Project")
    expect(chips[1]).toHaveTextContent("ae598df9")
    expect(chips[1]).not.toHaveTextContent("ae598df9-1111")
    expect(chips[1]).toHaveAttribute(
      "title",
      "ProjectAdmin @ project:ae598df9-1111-2222-3333-444455556666",
    )
  })

  it("renders an em-dash when the person has no grants", () => {
    render(<OperatorsTable users={[makeUser()]} operators={[makeOperator({ grants: [] })]} />)
    const row = screen.getByTestId("operator-row")
    expect(within(row).getByTestId("operator-grants-empty")).toHaveTextContent("—")
    expect(within(row).queryByTestId("operator-grant-chip")).not.toBeInTheDocument()
  })

  it("humanises the role pill and marks deactivated people, listing them last", () => {
    render(
      <OperatorsTable
        users={[
          makeUser({ user_id: "u-a", full_name: "Aaron", is_active: false, role: "operator" }),
          makeUser({ user_id: "u-z", full_name: "Zed", role: "superadmin" }),
        ]}
      />,
    )
    const rows = screen.getAllByTestId("operator-row")
    expect(rows[0]).toHaveAttribute("data-operator-id", "u-z")
    expect(within(rows[0]!).getByTestId("operator-role-pill")).toHaveTextContent("Platform super-admin")
    expect(within(rows[1]!).getByTestId("operator-inactive")).toHaveTextContent("Inactive")
    expect(screen.getByTestId("dashboard-card-operators-table")).toHaveTextContent("1 person can sign in")
  })

  it("caps the rows and links the overflow to the Team page", () => {
    const users = Array.from({ length: 9 }, (_, i) =>
      makeUser({ user_id: `u-${i}`, email: `p${i}@example.com`, full_name: `Person ${i}` }),
    )
    render(<OperatorsTable users={users} maxRows={6} />)
    expect(screen.getAllByTestId("operator-row")).toHaveLength(6)
    const more = screen.getByTestId("operators-table-overflow")
    expect(more).toHaveTextContent("+ 3 more")
    expect(more).toHaveAttribute("href", "/tenant/operators")
  })
})
