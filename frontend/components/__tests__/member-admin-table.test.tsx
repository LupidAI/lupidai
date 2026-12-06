import { describe, it, expect, vi } from "vitest"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"

import { AccessTable } from "@/components/access/access-table"
import {
  MemberAdminTable,
  hasInheritedGrant,
  memberSourceCounts,
  sourceCountsOverlap,
  mergeAccessRows,
  needsRoleChangeConfirm,
  type MemberRowVM,
} from "@/components/member-admin-table"
import type { AccessRow } from "@/lib/types"

vi.mock("next/link", () => ({
  default: ({
    href,
    children,
    ...rest
  }: { href: string; children: React.ReactNode } & Record<string, unknown>) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

const WS_ROLES = [
  "WorkspaceOwner",
  "WorkspaceAdmin",
  "WorkspaceEditor",
  "WorkspaceViewer",
] as const

const NOW = new Date().toISOString()
const ME = "me@acme.test"
const ALICE = "alice@acme.test"
const BOB = "bob@acme.test"

const MEMBERS: MemberRowVM[] = [
  { operator_email: ME, role: "WorkspaceOwner", granted_at: NOW, source: "direct" },
  { operator_email: ALICE, role: "WorkspaceAdmin", granted_at: NOW, source: "direct" },
  { operator_email: BOB, role: "WorkspaceEditor", granted_at: NOW, source: "direct" },
  {
    operator_email: "carol@acme.test",
    role: "WorkspaceViewer",
    granted_at: NOW,
    source: "group",
    group_id: "grp_eng",
    group_name: "Engineering",
  },
  {
    operator_email: "dave@acme.test",
    role: "TenantAdmin",
    granted_at: NOW,
    source: "inherited",
    inherited_from: { kind: "tenant", name: "Acme Corp" },
  },
]

function renderTable(
  overrides: Partial<React.ComponentProps<typeof MemberAdminTable>> = {},
) {
  const onChangeRole = vi.fn(() => Promise.resolve())
  const utils = render(
    <MemberAdminTable
      members={MEMBERS}
      roles={WS_ROLES}
      callerEmail={ME}
      onInvite={vi.fn()}
      onChangeRole={onChangeRole}
      onRemove={vi.fn()}
      {...overrides}
    />,
  )
  return { ...utils, onChangeRole }
}

async function pickRole(email: string, role: string) {
  fireEvent.click(screen.getByTestId(`member-role-${email}`))
  const option = await screen.findByTestId(`member-role-option-${role}`)
  // base-ui only commits a mouse click that started on the item.
  fireEvent.pointerDown(option, { pointerType: "mouse" })
  fireEvent.click(option)
}

describe("needsRoleChangeConfirm", () => {
  it("always confirms a change to your own role", () => {
    expect(
      needsRoleChangeConfirm({ from: "WorkspaceViewer", to: "WorkspaceEditor", isSelf: true, roles: WS_ROLES }),
    ).toBe(true)
  })
  it("confirms downgrading someone from Owner or Admin", () => {
    expect(
      needsRoleChangeConfirm({ from: "WorkspaceOwner", to: "WorkspaceViewer", isSelf: false, roles: WS_ROLES }),
    ).toBe(true)
    expect(
      needsRoleChangeConfirm({ from: "WorkspaceAdmin", to: "WorkspaceEditor", isSelf: false, roles: WS_ROLES }),
    ).toBe(true)
  })
  it("does not confirm upgrades or changes between lower roles", () => {
    expect(
      needsRoleChangeConfirm({ from: "WorkspaceAdmin", to: "WorkspaceOwner", isSelf: false, roles: WS_ROLES }),
    ).toBe(false)
    expect(
      needsRoleChangeConfirm({ from: "WorkspaceEditor", to: "WorkspaceViewer", isSelf: false, roles: WS_ROLES }),
    ).toBe(false)
  })
})

describe("mergeAccessRows", () => {
  const access: AccessRow[] = [
    { email: ME, role: "ProjectAdmin", source: "direct", granted_at: NOW },
    { email: ME, role: "ProjectAdmin", source: "cascade", granted_at: NOW },
    { email: "eve@acme.test", role: "ProjectAdmin", source: "cascade", granted_at: NOW },
    {
      email: "carol@acme.test",
      role: "ProjectViewer",
      source: "group",
      group_id: "grp_eng",
      group_name: "Engineering",
      granted_at: NOW,
    },
  ]
  const direct: MemberRowVM[] = [
    { operator_email: ME, role: "ProjectAdmin", granted_at: NOW, source: "direct" },
  ]
  const from = () => ({ kind: "workspace" as const, name: "Acme" })

  it("adds cascade rows as inherited, folding duplicates into the existing row", () => {
    const rows = mergeAccessRows(direct, access, { includeGroupRows: true, inheritedFrom: from })
    expect(rows.filter((r) => r.operator_email === ME)).toHaveLength(1)
    expect(rows[0].also_inherited).toEqual([
      { role: "ProjectAdmin", from: { kind: "workspace", name: "Acme" } },
    ])
    const eve = rows.find((r) => r.operator_email === "eve@acme.test")
    expect(eve?.source).toBe("inherited")
    expect(eve?.inherited_from).toEqual({ kind: "workspace", name: "Acme" })
    expect(rows.find((r) => r.source === "group")?.group_name).toBe("Engineering")
  })

  it("skips group rows when the member list already carries them", () => {
    const rows = mergeAccessRows(direct, access, { includeGroupRows: false, inheritedFrom: from })
    expect(rows.some((r) => r.source === "group")).toBe(false)
  })

  it("does not mutate the input rows", () => {
    mergeAccessRows(direct, access, { includeGroupRows: true, inheritedFrom: from })
    expect(direct[0].also_inherited).toBeUndefined()
  })
})

describe("MemberAdminTable", () => {
  it("shows human role names, never raw enums", () => {
    renderTable()
    const table = screen.getByTestId("member-admin-table")
    expect(table.textContent).not.toMatch(/Workspace(Owner|Admin|Editor|Viewer)|TenantAdmin/)
    expect(within(table).getByText("Owner")).toBeInTheDocument()
    expect(within(table).getByText("Tenant admin")).toBeInTheDocument()
  })

  it("heading reads Members with the number of people", () => {
    renderTable()
    expect(screen.getByTestId("member-admin-heading")).toHaveTextContent("Members (5)")
  })

  it("marks inherited rows read-only and says where they come from", () => {
    renderTable()
    const row = screen.getByTestId("member-row-dave@acme.test")
    expect(row).toHaveAttribute("data-source", "inherited")
    expect(within(row).getByText(/from tenant Acme Corp/)).toBeInTheDocument()
    expect(within(row).getByTestId("member-remove-dave@acme.test")).toBeDisabled()
    expect(within(row).queryByRole("combobox")).toBeNull()
  })

  it("filters rows by source and shows per-source counts", () => {
    renderTable()
    expect(screen.getByTestId("who-can-access-direct")).toHaveAttribute("data-count", "3")
    expect(screen.getByTestId("who-can-access-group")).toHaveAttribute("data-count", "1")
    expect(screen.getByTestId("who-can-access-cascade")).toHaveAttribute("data-count", "1")

    fireEvent.click(screen.getByTestId("who-can-access-cascade"))
    expect(screen.getByTestId("member-row-dave@acme.test")).toBeInTheDocument()
    expect(screen.queryByTestId(`member-row-${ALICE}`)).toBeNull()

    fireEvent.click(screen.getByTestId("who-can-access-all"))
    expect(screen.getByTestId(`member-row-${ALICE}`)).toBeInTheDocument()
  })

  it("explains the cascade once, in the Source header, only when given", () => {
    const { unmount } = renderTable()
    expect(screen.queryByTestId("cascade-note")).toBeNull()
    unmount()
    renderTable({ cascadeInfo: "Tenant admins get Admin here." })
    expect(screen.getAllByTestId("cascade-note")).toHaveLength(1)
  })

  it("requires confirmation before demoting yourself", async () => {
    const { onChangeRole } = renderTable()
    await pickRole(ME, "WorkspaceViewer")

    const dialog = await screen.findByTestId("member-role-confirm")
    expect(dialog).toHaveTextContent("Change your own role?")
    expect(dialog).toHaveTextContent("from Owner to Viewer")
    expect(onChangeRole).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId("member-role-confirm-confirm"))
    await waitFor(() => expect(onChangeRole).toHaveBeenCalledWith(ME, "WorkspaceViewer"))
  })

  it("cancelling the self-demotion leaves the role unchanged", async () => {
    const { onChangeRole } = renderTable()
    await pickRole(ME, "WorkspaceEditor")
    await screen.findByTestId("member-role-confirm")
    fireEvent.click(screen.getByTestId("member-role-confirm-cancel"))
    await waitFor(() => expect(screen.queryByTestId("member-role-confirm")).toBeNull())
    expect(onChangeRole).not.toHaveBeenCalled()
  })

  it("requires confirmation to downgrade someone else from Admin", async () => {
    const { onChangeRole } = renderTable()
    await pickRole(ALICE, "WorkspaceViewer")
    const dialog = await screen.findByTestId("member-role-confirm")
    expect(dialog).toHaveTextContent(`Change ${ALICE} to Viewer?`)
    expect(onChangeRole).not.toHaveBeenCalled()
  })

  it("changes a non-admin's role straight away", async () => {
    const { onChangeRole } = renderTable()
    await pickRole(BOB, "WorkspaceViewer")
    await waitFor(() => expect(onChangeRole).toHaveBeenCalledWith(BOB, "WorkspaceViewer"))
    expect(screen.queryByTestId("member-role-confirm")).toBeNull()
  })

  it("offers Bulk invite in the invite split button when provided", async () => {
    const onBulkInvite = vi.fn()
    renderTable({ onBulkInvite, bulkInviteTestId: "bulk-item" })
    fireEvent.click(screen.getByTestId("member-admin-invite-menu"))
    fireEvent.click(await screen.findByTestId("bulk-item"))
    expect(onBulkInvite).toHaveBeenCalled()
  })

  it("keeps the invite button but disables it without permission", () => {
    renderTable({ canInvite: false })
    expect(screen.getByTestId("member-admin-invite-button")).toBeDisabled()
  })
})

describe("inherited count (folded cascade grants)", () => {
  const PROJECT_ROLES = ["ProjectAdmin", "ProjectEditor", "ProjectViewer"] as const
  const ADMIN = "r06-admin@acme.test"
  // Live shape from project r06-endpoint: the admin has a direct grant here
  // AND a cascade grant from the workspace, so the cascade folds into the
  // direct row as `also_inherited`.
  const members: MemberRowVM[] = [
    { operator_email: ADMIN, role: "ProjectAdmin", granted_at: NOW, source: "direct" },
    { operator_email: BOB, role: "ProjectViewer", granted_at: NOW, source: "direct" },
  ]
  const access: AccessRow[] = [
    { email: ADMIN, role: "ProjectAdmin", source: "direct", granted_at: NOW },
    { email: BOB, role: "ProjectViewer", source: "direct", granted_at: NOW },
    { email: ADMIN, role: "ProjectAdmin", source: "cascade", granted_at: NOW },
  ]
  const from = () => ({ kind: "workspace" as const, name: "Acme" })

  it("counts rows with folded grants toward Inherited and keeps them under the Inherited filter", () => {
    const rows = mergeAccessRows(members, access, { includeGroupRows: false, inheritedFrom: from })
    expect(rows).toHaveLength(2)
    expect(memberSourceCounts(rows)).toEqual({ direct: 2, group: 0, inherited: 1 })
    expect(rows.filter(hasInheritedGrant).map((r) => r.operator_email)).toEqual([ADMIN])

    render(
      <MemberAdminTable
        members={rows}
        roles={PROJECT_ROLES}
        scopeLabel="project"
        callerEmail={ME}
        onInvite={vi.fn()}
        onChangeRole={vi.fn()}
        onRemove={vi.fn()}
      />,
    )
    expect(screen.getByTestId("who-can-access-cascade")).toHaveAttribute("data-count", "1")
    fireEvent.click(screen.getByTestId("who-can-access-cascade"))
    expect(screen.getByTestId(`member-row-${ADMIN}`)).toBeInTheDocument()
    expect(screen.queryByTestId(`member-row-${BOB}`)).toBeNull()
  })

  it("All equals the rendered row count when a cascade grant folds into a direct row", () => {
    // r06-endpoint as served live: one member (the admin) with a direct
    // grant here plus a workspace cascade grant folded into the same row.
    const live: MemberRowVM[] = [
      { operator_email: ADMIN, role: "ProjectAdmin", granted_at: NOW, source: "direct" },
    ]
    const liveAccess: AccessRow[] = [
      { email: ADMIN, role: "ProjectAdmin", source: "direct", granted_at: NOW },
      { email: ADMIN, role: "ProjectAdmin", source: "cascade", granted_at: NOW },
    ]
    const rows = mergeAccessRows(live, liveAccess, { includeGroupRows: false, inheritedFrom: from })
    expect(memberSourceCounts(rows)).toEqual({ direct: 1, group: 0, inherited: 1 })

    render(
      <MemberAdminTable
        members={rows}
        roles={PROJECT_ROLES}
        scopeLabel="project"
        onInvite={vi.fn()}
        onChangeRole={vi.fn()}
        onRemove={vi.fn()}
      />,
    )
    const rendered = within(screen.getByTestId("member-admin-table"))
      .getAllByTestId(/^member-row-/)
    expect(rendered).toHaveLength(1)
    expect(screen.getByTestId("who-can-access-all")).toHaveAttribute(
      "data-count",
      String(rendered.length),
    )
    expect(screen.getByTestId("who-can-access-direct")).toHaveAttribute("data-count", "1")
    expect(screen.getByTestId("who-can-access-cascade")).toHaveAttribute("data-count", "1")
  })

  it("counts people, not grants: every chip equals the rows its filter shows", () => {
    // W6-T10: eve inherits from both the workspace and the tenant. The
    // Access provenance page lists those as two grants (3 cascade rows in
    // all); Members shows one row per person, so Inherited counts eve once.
    const tenantFrom = (r: AccessRow) =>
      r.role === "TenantAdmin"
        ? { kind: "tenant" as const, name: "Lupid" }
        : { kind: "workspace" as const, name: "Acme" }
    const wide: AccessRow[] = [
      ...access,
      // Someone with only inherited access, from both the workspace and the tenant.
      { email: "eve@acme.test", role: "ProjectAdmin", source: "cascade", granted_at: NOW },
      { email: "eve@acme.test", role: "TenantAdmin", source: "cascade", granted_at: NOW },
    ]
    const rows = mergeAccessRows(members, wide, { includeGroupRows: false, inheritedFrom: tenantFrom })
    expect(memberSourceCounts(rows)).toEqual({ direct: 2, group: 0, inherited: 2 })

    const { unmount } = render(
      <MemberAdminTable
        members={rows}
        roles={PROJECT_ROLES}
        scopeLabel="project"
        onInvite={vi.fn()}
        onChangeRole={vi.fn()}
        onRemove={vi.fn()}
      />,
    )
    const table = () => within(screen.getByTestId("member-admin-table"))
    for (const chip of ["all", "direct", "group", "cascade"] as const) {
      const button = screen.getByTestId(`who-can-access-${chip}`)
      fireEvent.click(button)
      const shown = table().queryAllByTestId(/^member-row-/).length
      expect(button).toHaveAttribute("data-count", String(shown))
    }
    unmount()

    render(<AccessTable rows={wide} />)
    expect(screen.getByTestId("access-source-filter-cascade")).toHaveAttribute("data-count", "3")
  })

  it("explains overlapping counts with a tooltip hint only when they overlap", async () => {
    const live: MemberRowVM[] = [
      { operator_email: ADMIN, role: "ProjectAdmin", granted_at: NOW, source: "direct" },
    ]
    const liveAccess: AccessRow[] = [
      { email: ADMIN, role: "ProjectAdmin", source: "direct", granted_at: NOW },
      { email: ADMIN, role: "ProjectAdmin", source: "cascade", granted_at: NOW },
    ]
    const rows = mergeAccessRows(live, liveAccess, { includeGroupRows: false, inheritedFrom: from })
    expect(sourceCountsOverlap(memberSourceCounts(rows), rows.length)).toBe(true)
    const { unmount } = render(
      <MemberAdminTable
        members={rows}
        roles={PROJECT_ROLES}
        scopeLabel="project"
        onInvite={vi.fn()}
        onChangeRole={vi.fn()}
        onRemove={vi.fn()}
      />,
    )
    const hint = screen.getByTestId("member-admin-counts-overlap")
    expect(hint).toHaveAccessibleName(
      "Counts can overlap: a person can have direct and inherited access.",
    )
    fireEvent.focus(hint)
    fireEvent.mouseEnter(hint)
    expect(
      await screen.findByText("Counts can overlap: a person can have direct and inherited access.", {
        selector: ":not(button)",
      }),
    ).toBeInTheDocument()
    unmount()

    // Direct-only members: the chips add up to All, so no hint.
    render(
      <MemberAdminTable
        members={members}
        roles={PROJECT_ROLES}
        scopeLabel="project"
        onInvite={vi.fn()}
        onChangeRole={vi.fn()}
        onRemove={vi.fn()}
      />,
    )
    expect(screen.queryByTestId("member-admin-counts-overlap")).toBeNull()
  })
})
