"use client"

/**
 * Shared members page body (UX-52 / UX-12 / UX-13).
 *
 * Reused by:
 *   - `app/(dashboard)/workspaces/[ws]/members/page.tsx`
 *   - `app/(dashboard)/workspaces/[ws]/projects/[p]/members/page.tsx`
 *
 * Renders the `PageHeader` ("Members" + a count, Invite member with an
 * optional Bulk invite split), a Source filter (Direct · Group ·
 * Inherited) and the members table. The cascade is explained exactly once:
 * an (i) popover next to the Source column header (`cascadeInfo`).
 *
 * Rows (`MemberRowVM`):
 *   - `direct`    — a grant on this scope; role and removal are editable.
 *   - `group`     — granted through a tenant group; read-only, links to the
 *                   group page.
 *   - `inherited` — the backend's `cascade` source: access that comes from
 *                   the parent workspace or the tenant. Read-only and muted,
 *                   labelled with where it comes from.
 * `mergeAccessRows()` folds the access endpoint's group/cascade rows into the
 * member list; a person who already has a row gets an "Also inherited from…"
 * note instead of a second row.
 *
 * Roles never render raw (`humanizeRole`). Changing your own role, or
 * lowering someone from Owner/Admin, goes through `ConfirmActionDialog`.
 */

import Link from "next/link"
import { useMemo, useState, type ReactNode } from "react"
import { ChevronDown, Info, Users } from "lucide-react"

import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { CascadeInfo } from "@/components/cascade-note"
import {
  SourceFilter,
  type SourceCounts,
  type SourceFilterValue,
} from "@/components/access/who-can-access-card"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { humanizeRole } from "@/lib/humanize"
import type { AccessRow } from "@/lib/types"
import { cn, formatDistanceToNow } from "@/lib/utils"

import { ConfirmRemoveDialog } from "./confirm-remove-dialog"
import { InviteMemberDialog } from "./invite-member-dialog"

export type MemberSource = "direct" | "group" | "inherited"

export interface InheritedFrom {
  kind: "workspace" | "tenant"
  name: string
}

export type MemberRowVM = {
  operator_email: string
  role: string
  granted_at: string
  /** Provenance of the grant. */
  source: MemberSource
  /** Present iff `source === "group"`. */
  group_name?: string | null
  /** Present iff `source === "group"`. Links the provenance badge to the group page. */
  group_id?: string | null
  /** Present iff `source === "inherited"`: where the access comes from. */
  inherited_from?: InheritedFrom | null
  /** Inherited access the same person also holds (folded into this row). */
  also_inherited?: { role: string; from: InheritedFrom }[]
}

// ── Roles ────────────────────────────────────────────────────────────────

/** One-line description per role, shown under the label in the role picker. */
export const ROLE_DESCRIPTIONS: Readonly<Record<string, string>> = {
  WorkspaceOwner: "Full control, including members and deleting the workspace",
  WorkspaceAdmin: "Manage projects, policies, add-ons and members",
  WorkspaceEditor: "Create projects and change policies; can't manage members",
  WorkspaceViewer: "Read-only access to the workspace",
  ProjectAdmin: "Full control of this project, including members",
  ProjectEditor: "Change policies and agents; can't manage members",
  ProjectViewer: "Read-only access to the project",
}

const PRIVILEGED_ROLES = new Set([
  "WorkspaceOwner",
  "WorkspaceAdmin",
  "ProjectAdmin",
])

/**
 * Whether a role change must be confirmed: always for your own role, and
 * for any move from Owner/Admin to a role ranked below it. `roles` is the
 * scope's role list, highest first.
 */
export function needsRoleChangeConfirm({
  from,
  to,
  isSelf,
  roles,
}: {
  from: string
  to: string
  isSelf: boolean
  roles: readonly string[]
}): boolean {
  if (from === to) return false
  if (isSelf) return true
  if (!PRIVILEGED_ROLES.has(from)) return false
  const fromRank = roles.indexOf(from)
  const toRank = roles.indexOf(to)
  // Unknown ranks: be safe and ask.
  if (fromRank < 0 || toRank < 0) return true
  return toRank > fromRank
}

function isDowngrade(from: string, to: string, roles: readonly string[]) {
  const a = roles.indexOf(from)
  const b = roles.indexOf(to)
  return a >= 0 && b >= 0 && b > a
}

// ── Merge ────────────────────────────────────────────────────────────────

/**
 * Fold the access endpoint's rows into the member list.
 *
 * - `cascade` rows become `inherited` rows (or an `also_inherited` note on
 *   the person's existing row, so nobody is listed twice).
 * - `group` rows are added only when `includeGroupRows` — the workspace
 *   member list already carries them; the project one doesn't.
 * - `direct` access rows are ignored: the member list is the source of truth.
 */
export function mergeAccessRows(
  members: MemberRowVM[],
  accessRows: AccessRow[],
  opts: {
    includeGroupRows: boolean
    inheritedFrom: (row: AccessRow) => InheritedFrom
  },
): MemberRowVM[] {
  const out: MemberRowVM[] = members.map((m) => ({ ...m }))
  const keyOf = (m: MemberRowVM) =>
    `${m.operator_email}|${m.role}|${m.source}|${m.group_id ?? ""}`
  const seen = new Set(out.map(keyOf))

  for (const r of accessRows) {
    if (r.source === "group") {
      if (!opts.includeGroupRows) continue
      const row: MemberRowVM = {
        operator_email: r.email,
        role: r.role,
        granted_at: r.granted_at,
        source: "group",
        group_id: r.group_id ?? null,
        group_name: r.group_name ?? null,
      }
      if (!seen.has(keyOf(row))) {
        seen.add(keyOf(row))
        out.push(row)
      }
    } else if (r.source === "cascade") {
      const from = opts.inheritedFrom(r)
      const existing = out.find((m) => m.operator_email === r.email)
      if (existing) {
        const also = existing.also_inherited ?? []
        const dup =
          (existing.source === "inherited" &&
            existing.role === r.role &&
            existing.inherited_from?.kind === from.kind) ||
          also.some((a) => a.role === r.role && a.from.kind === from.kind)
        if (!dup) existing.also_inherited = [...also, { role: r.role, from }]
        continue
      }
      out.push({
        operator_email: r.email,
        role: r.role,
        granted_at: r.granted_at,
        source: "inherited",
        inherited_from: from,
      })
    }
  }
  return out
}

// ── Source counts ────────────────────────────────────────────────────────

/** Whether the row carries any inherited grant (its own, or folded in). */
export function hasInheritedGrant(m: MemberRowVM): boolean {
  return m.source === "inherited" || (m.also_inherited?.length ?? 0) > 0
}

/**
 * Per-source counts for the Source filter — one per *person* (row).
 *
 * W6-T10: every chip's count is exactly the number of rows its filter shows.
 * Direct and Group count rows by their own source; Inherited counts rows
 * that carry any inherited grant (`hasInheritedGrant`: an inherited row, or
 * a Direct/Group row with grants folded in as `also_inherited`). It used to
 * count grants, so one person inherited from both the workspace and the
 * tenant counted twice while the filter showed one row. (The Access
 * provenance page lists grants, one per row, so its count is per grant.)
 *
 * A person with direct *and* inherited access counts under both chips, so
 * the chips can sum to more than All; the All segment takes
 * `members.length` (see `SourceFilter`'s `total`) and
 * `sourceCountsOverlap` drives the "counts can overlap" hint.
 */
export function memberSourceCounts(members: MemberRowVM[]): SourceCounts {
  let direct = 0
  let group = 0
  let inherited = 0
  for (const m of members) {
    if (m.source === "direct") direct += 1
    else if (m.source === "group") group += 1
    if (hasInheritedGrant(m)) inherited += 1
  }
  return { direct, group, inherited }
}

/** Whether the per-source chips sum to more than the row count. */
export function sourceCountsOverlap(counts: SourceCounts, total: number): boolean {
  return counts.direct + counts.group + counts.inherited > total
}

const COUNTS_OVERLAP_HINT =
  "Counts can overlap: a person can have direct and inherited access."

// ── Component ────────────────────────────────────────────────────────────

type Props = {
  members: MemberRowVM[]
  /** Role options for THIS scope (workspace vs project), highest first. */
  roles: readonly string[]
  /** "workspace" | "project" — used in copy. */
  scopeLabel?: "workspace" | "project"
  /** One-line PageHeader description. */
  description?: ReactNode
  /** Cascade explanation for the Source column's (i) popover. */
  cascadeInfo?: ReactNode
  cascadeInfoHref?: string
  cascadeInfoHrefLabel?: string
  /** Caller's email — used for the "you" badge + self-change confirmations. */
  callerEmail?: string
  onInvite: (email: string, role: string) => void
  /**
   * Return the mutation promise (`mutateAsync`) so the role confirmation
   * can stay open and show the error when the change fails.
   */
  onChangeRole: (email: string, newRole: string) => Promise<unknown> | void
  onRemove: (email: string) => void
  /** When set, the Invite button becomes a split button with "Bulk invite". */
  onBulkInvite?: () => void
  bulkInviteTestId?: string
  isLoading?: boolean
  /**
   * RBAC gates resolved by the page via `useEffectiveActions` at the
   * relevant scope (workspace `WorkspaceMember*` / project `ProjectMember*`).
   * Default `true` so callers that have not yet wired live actions keep
   * the previous always-enabled behaviour; the live pages pass real values.
   */
  canInvite?: boolean
  canChangeRole?: boolean
  canRemove?: boolean
}

type PendingRoleChange = {
  email: string
  from: string
  to: string
  isSelf: boolean
}

/** "workspace Acme" / "tenant Lupid"; "the tenant" while the name loads. */
export function inheritedLabel(from: InheritedFrom): string {
  const kind = from.kind === "tenant" ? "tenant" : "workspace"
  return from.name ? `${kind} ${from.name}` : `the ${kind}`
}

export function MemberAdminTable({
  members,
  roles,
  scopeLabel = "workspace",
  description,
  cascadeInfo,
  cascadeInfoHref,
  cascadeInfoHrefLabel,
  callerEmail,
  onInvite,
  onChangeRole,
  onRemove,
  onBulkInvite,
  bulkInviteTestId = "member-admin-bulk-invite",
  isLoading,
  canInvite = true,
  canChangeRole = true,
  canRemove = true,
}: Props) {
  const [inviteOpen, setInviteOpen] = useState(false)
  const [confirmRemove, setConfirmRemove] = useState<string | null>(null)
  // `pendingRole` outlives `roleDialogOpen` so the copy doesn't blank out
  // while the dialog animates closed.
  const [pendingRole, setPendingRole] = useState<PendingRoleChange | null>(
    null,
  )
  const [roleDialogOpen, setRoleDialogOpen] = useState(false)
  const [sourceFilter, setSourceFilter] = useState<SourceFilterValue>("all")

  const counts: SourceCounts = useMemo(() => memberSourceCounts(members), [members])
  const peopleCount = useMemo(
    () => new Set(members.map((m) => m.operator_email)).size,
    [members],
  )
  const visible = useMemo(
    () =>
      sourceFilter === "all"
        ? members
        : sourceFilter === "inherited"
          ? members.filter(hasInheritedGrant)
          : members.filter((m) => m.source === sourceFilter),
    [members, sourceFilter],
  )

  const confirmBody =
    confirmRemove === callerEmail
      ? "You are about to remove YOURSELF. You may lose access to this scope."
      : confirmRemove
        ? `Remove ${confirmRemove} from this ${scopeLabel}?`
        : ""

  const requestRoleChange = (m: MemberRowVM, to: string) => {
    const isSelf = callerEmail !== undefined && m.operator_email === callerEmail
    if (needsRoleChangeConfirm({ from: m.role, to, isSelf, roles })) {
      setPendingRole({ email: m.operator_email, from: m.role, to, isSelf })
      setRoleDialogOpen(true)
      return
    }
    // The page's mutation surfaces its own error toast.
    void Promise.resolve(onChangeRole(m.operator_email, to)).catch(() => {})
  }

  const roleConfirmCopy = (() => {
    if (!pendingRole) return null
    const from = humanizeRole(pendingRole.from)
    const to = humanizeRole(pendingRole.to)
    const down = isDowngrade(pendingRole.from, pendingRole.to, roles)
    if (pendingRole.isSelf) {
      return {
        title: "Change your own role?",
        consequence: [
          `Your role on this ${scopeLabel} changes from ${from} to ${to}.`,
          down
            ? "You may lose the ability to manage members, and you can't undo this yourself. Another owner or admin would have to restore it."
            : "This takes effect for your next action.",
        ],
      }
    }
    return {
      title: `Change ${pendingRole.email} to ${to}?`,
      consequence: [
        `Their role on this ${scopeLabel} changes from ${from} to ${to}.`,
        "They lose what the higher role allowed straight away, including managing members.",
      ],
    }
  })()

  const inviteControl = canInvite ? (
    <div className="inline-flex items-center">
      <Button
        onClick={() => setInviteOpen(true)}
        data-testid="member-admin-invite-button"
        className={cn(onBulkInvite && "rounded-r-none")}
      >
        Invite member
      </Button>
      {onBulkInvite && (
        <DropdownMenu>
          <DropdownMenuTrigger
            render={
              <Button
                aria-label="More ways to invite"
                className="rounded-l-none border-l border-l-primary-foreground/25 px-2"
                data-testid="member-admin-invite-menu"
              />
            }
          >
            <ChevronDown className="size-4" aria-hidden />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem
              onClick={() => onBulkInvite()}
              data-testid={bulkInviteTestId}
            >
              <Users aria-hidden />
              Bulk invite…
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </div>
  ) : (
    <Tooltip>
      <TooltipTrigger
        render={
          <span className="inline-block">
            <Button disabled data-testid="member-admin-invite-button">
              Invite member
            </Button>
          </span>
        }
      />
      <TooltipContent>Your role does not allow inviting members.</TooltipContent>
    </Tooltip>
  )

  const renderSource = (m: MemberRowVM) => {
    const testId = `member-source-${m.operator_email}`
    if (m.source === "direct") {
      return (
        <Badge variant="secondary" data-testid={testId}>
          Direct
        </Badge>
      )
    }
    if (m.source === "group") {
      const name = m.group_name ?? "a group"
      const badge = (
        <Badge variant="outline">
          <Users aria-hidden />
          {name}
        </Badge>
      )
      return (
        <Tooltip>
          <TooltipTrigger
            render={
              m.group_id ? (
                <Link href={`/tenant/groups/${m.group_id}`} data-testid={testId}>
                  {badge}
                </Link>
              ) : (
                <span data-testid={testId}>{badge}</span>
              )
            }
          />
          <TooltipContent>
            Granted through the {name} group. Remove them from the group to
            revoke.
          </TooltipContent>
        </Tooltip>
      )
    }
    return (
      <span className="flex flex-col gap-0.5" data-testid={testId}>
        <Badge variant="ghost" className="px-0">
          Inherited
        </Badge>
        {m.inherited_from && (
          <span className="text-meta text-fg-tertiary">
            from {inheritedLabel(m.inherited_from)}
          </span>
        )}
      </span>
    )
  }

  const readOnlyReason = (m: MemberRowVM): string =>
    m.source === "group"
      ? "Granted through a group. Remove them from the group to revoke."
      : m.inherited_from
        ? `Inherited from ${inheritedLabel(m.inherited_from)}. Change it there.`
        : "Inherited access. Change it where it is granted."

  const colSpan = 5

  return (
    <TooltipProvider>
      <div className="flex flex-col gap-4">
        <PageHeader
          icon={ENTITY_ICONS.member}
          title={
            <span data-testid="member-admin-heading">
              Members{" "}
              {!isLoading && (
                <span className="font-normal text-fg-tertiary tabular-nums">
                  <span className="sr-only">(</span>
                  {peopleCount}
                  <span className="sr-only">)</span>
                </span>
              )}
            </span>
          }
          description={description}
          primaryAction={inviteControl}
          testId="member-admin-header"
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-1.5">
            <SourceFilter
              value={sourceFilter}
              onChange={setSourceFilter}
              counts={counts}
              // A person can count under Direct/Group and Inherited, so the
              // chips can sum past the row count; All must equal the rows.
              total={members.length}
            />
            {sourceCountsOverlap(counts, members.length) && (
              <Tooltip>
                <TooltipTrigger
                  render={
                    <button
                      type="button"
                      aria-label={COUNTS_OVERLAP_HINT}
                      data-testid="member-admin-counts-overlap"
                      className="inline-flex size-6 items-center justify-center rounded-md text-fg-tertiary outline-none transition-colors hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                    >
                      <Info className="size-3.5" aria-hidden />
                    </button>
                  }
                />
                <TooltipContent>{COUNTS_OVERLAP_HINT}</TooltipContent>
              </Tooltip>
            )}
          </div>
        </div>

        <Table data-testid="member-admin-table">
          <TableHeader>
            <TableRow>
              <TableHead>Member</TableHead>
              <TableHead>Role</TableHead>
              <TableHead>
                <span className="inline-flex items-center gap-1">
                  Source
                  {cascadeInfo && (
                    <CascadeInfo
                      href={cascadeInfoHref}
                      hrefLabel={cascadeInfoHrefLabel}
                    >
                      {cascadeInfo}
                    </CascadeInfo>
                  )}
                </span>
              </TableHead>
              <TableHead>Granted</TableHead>
              <TableHead>
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {isLoading && (
              <TableRow>
                <TableCell
                  colSpan={colSpan}
                  className="py-4 text-fg-secondary"
                  data-testid="member-admin-loading"
                >
                  Loading members…
                </TableCell>
              </TableRow>
            )}
            {!isLoading && members.length === 0 && (
              <TableRow>
                <TableCell
                  colSpan={colSpan}
                  className="py-4 text-fg-secondary"
                  data-testid="member-admin-empty"
                >
                  No members yet. Invite someone to give them a role on this{" "}
                  {scopeLabel}.
                </TableCell>
              </TableRow>
            )}
            {!isLoading && members.length > 0 && visible.length === 0 && (
              <TableRow>
                <TableCell
                  colSpan={colSpan}
                  className="py-4 text-fg-secondary"
                  data-testid="member-admin-filter-empty"
                >
                  No members with this source.{" "}
                  <button
                    type="button"
                    className="text-primary underline-offset-4 hover:underline"
                    onClick={() => setSourceFilter("all")}
                  >
                    Show all
                  </button>
                </TableCell>
              </TableRow>
            )}
            {visible.map((m) => {
              const isSelf =
                callerEmail !== undefined && m.operator_email === callerEmail
              const editable = m.source === "direct"
              const inherited = m.source === "inherited"
              return (
                <TableRow
                  key={`${m.operator_email}:${m.role}:${m.source}:${m.group_id ?? ""}`}
                  data-testid={`member-row-${m.operator_email}`}
                  data-source={m.source}
                  className={cn(inherited && "text-fg-secondary")}
                >
                  <TableCell>
                    <span className="flex flex-wrap items-center gap-2">
                      <span
                        className={cn(
                          inherited ? "text-fg-secondary" : "text-foreground",
                        )}
                      >
                        {m.operator_email}
                      </span>
                      {isSelf && <Badge variant="outline">You</Badge>}
                    </span>
                  </TableCell>
                  <TableCell>
                    {editable && canChangeRole ? (
                      <Select
                        value={m.role}
                        onValueChange={(r) => {
                          if (typeof r === "string" && r && r !== m.role) {
                            requestRoleChange(m, r)
                          }
                        }}
                      >
                        <SelectTrigger
                          className="w-44"
                          aria-label={`Role for ${m.operator_email}`}
                          data-testid={`member-role-${m.operator_email}`}
                        >
                          <SelectValue>
                            {(v: unknown) => humanizeRole(String(v ?? ""))}
                          </SelectValue>
                        </SelectTrigger>
                        <SelectContent
                          className="min-w-72"
                          alignItemWithTrigger={false}
                          align="start"
                        >
                          {roles.map((r) => (
                            <SelectItem
                              key={r}
                              value={r}
                              data-testid={`member-role-option-${r}`}
                            >
                              <span className="flex flex-col gap-0.5 py-0.5">
                                <span>{humanizeRole(r)}</span>
                                {ROLE_DESCRIPTIONS[r] && (
                                  <span className="text-meta whitespace-normal text-fg-tertiary">
                                    {ROLE_DESCRIPTIONS[r]}
                                  </span>
                                )}
                              </span>
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    ) : editable && !canChangeRole ? (
                      <Tooltip>
                        <TooltipTrigger
                          render={
                            <span
                              className="inline-block"
                              data-testid={`member-role-${m.operator_email}`}
                            >
                              <Select value={m.role} disabled>
                                <SelectTrigger className="w-44">
                                  <SelectValue>
                                    {(v: unknown) =>
                                      humanizeRole(String(v ?? ""))
                                    }
                                  </SelectValue>
                                </SelectTrigger>
                              </Select>
                            </span>
                          }
                        />
                        <TooltipContent>
                          Your role does not allow changing member roles.
                        </TooltipContent>
                      </Tooltip>
                    ) : (
                      <span
                        className="text-fg-secondary"
                        data-testid={`member-role-${m.operator_email}`}
                      >
                        {humanizeRole(m.role)}
                      </span>
                    )}
                  </TableCell>
                  <TableCell>
                    {renderSource(m)}
                    {m.also_inherited && m.also_inherited.length > 0 && (
                      <span
                        className="mt-1 block text-meta text-fg-tertiary"
                        data-testid={`member-also-inherited-${m.operator_email}`}
                      >
                        Also {humanizeRole(m.also_inherited[0].role)} from{" "}
                        {inheritedLabel(m.also_inherited[0].from)}
                        {m.also_inherited.length > 1 &&
                          ` +${m.also_inherited.length - 1} more`}
                      </span>
                    )}
                  </TableCell>
                  <TableCell
                    className="text-fg-secondary"
                    title={new Date(m.granted_at).toLocaleString()}
                  >
                    {formatDistanceToNow(m.granted_at)}
                  </TableCell>
                  <TableCell className="text-right">
                    {editable && canRemove ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-fg-secondary hover:text-destructive"
                        onClick={() => setConfirmRemove(m.operator_email)}
                        data-testid={`member-remove-${m.operator_email}`}
                      >
                        Remove
                      </Button>
                    ) : (
                      <Tooltip>
                        <TooltipTrigger
                          render={
                            <span className="inline-block">
                              <Button
                                variant="ghost"
                                size="sm"
                                disabled
                                data-testid={`member-remove-${m.operator_email}`}
                              >
                                Remove
                              </Button>
                            </span>
                          }
                        />
                        <TooltipContent>
                          {editable
                            ? "Your role does not allow removing members."
                            : readOnlyReason(m)}
                        </TooltipContent>
                      </Tooltip>
                    )}
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </div>

      <InviteMemberDialog
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        roles={roles}
        onInvite={(email, role) => {
          onInvite(email, role)
          setInviteOpen(false)
        }}
      />
      <ConfirmRemoveDialog
        target={confirmRemove}
        title="Remove member"
        body={confirmBody}
        onClose={() => setConfirmRemove(null)}
        onConfirm={() => {
          if (confirmRemove) onRemove(confirmRemove)
          setConfirmRemove(null)
        }}
      />
      <ConfirmActionDialog
        open={roleDialogOpen}
        onOpenChange={setRoleDialogOpen}
        title={roleConfirmCopy?.title ?? ""}
        consequence={roleConfirmCopy?.consequence ?? []}
        confirmLabel="Change role"
        tone="warning"
        applies="now"
        onConfirm={async () => {
          if (!pendingRole) return
          await onChangeRole(pendingRole.email, pendingRole.to)
        }}
        testId="member-role-confirm"
      />
    </TooltipProvider>
  )
}
