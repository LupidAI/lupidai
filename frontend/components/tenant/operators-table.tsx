"use client"

/**
 * Tenant-overview "Team" card (W6-T1 / UX-56).
 *
 * A compact, read-only list of the people who can sign in to this tenant,
 * with a "Manage team →" link to the Team page (`/tenant/operators`), where
 * every management action (add, change role, deactivate, reset password)
 * lives. This card never duplicates those actions.
 *
 * One source, labelled (W2P note): the list and its count come from the
 * identity-provider directory (`GET /api/auth/users`, the same source and
 * query key the Team page uses), so the card and the Team page always agree.
 * Lupid's own operator records (`GET /tenant/operators`) only enrich each row
 * with its access grants (matched by email). When the identity provider
 * can't be reached, the card falls back to those records, says so, and offers
 * Retry; with nothing at all to show it renders an ErrorState instead of a
 * misleading "No one yet / 0". When the directory loads but Lupid's records
 * don't (`grantsError`), rows can't show grants: the card says "Access grants
 * couldn't be loaded" (with Retry) instead of an em-dash per row, which would
 * read as "nobody has any access".
 *
 * The export keeps its historical name (`OperatorsTable`) and the
 * `operators-table*` / `operator-*` test-ids so existing specs keep
 * anchoring. `TeamCard` is the same component under its UI name.
 */

import Link from "next/link"
import { ArrowRight, RefreshCw } from "lucide-react"

import type { Operator, OperatorGrant } from "@/lib/types"
import { DashboardCard } from "@/components/dashboard/dashboard-card"
import { ErrorState } from "@/components/error-state"
import { Button } from "@/components/ui/button"
import { humanizeRole, sentenceCase } from "@/lib/humanize"

/** Why the card couldn't produce a trustworthy list (see `error` prop). */
export interface OperatorsTableError {
  /** Title of the error state. Default "Couldn't load your team". */
  title?: string
  /** Plain-language context under the title. */
  description?: string
  /** Raw message, shown only inside the collapsed "Details" disclosure. */
  details?: string
}

/** One person from the identity-provider directory (`/api/auth/users`). */
export interface TeamUser {
  user_id: string
  email: string
  full_name?: string | null
  role: string
  is_active?: boolean
}

interface OperatorsTableProps {
  /**
   * The identity-provider directory. `null`/`undefined` while it is loading
   * or when it couldn't be read; the card then falls back to `operators`.
   */
  users?: TeamUser[] | null
  /** Lupid operator records: grants per person, and the fallback list. */
  operators?: Operator[]
  isLoading?: boolean
  /** Cap rendered rows to keep the landing card compact. */
  maxRows?: number
  /**
   * Set when the data behind the card failed to load. With no rows to show,
   * the card renders an ErrorState (plus Retry). When it can still show
   * Lupid's records, it shows them with a one-line "may be incomplete" note.
   */
  error?: OperatorsTableError | null
  /**
   * Set when Lupid's operator records (the source of each person's grants)
   * failed to load. The rows then show no per-row grant state and the card
   * shows a one-line "Access grants couldn't be loaded" note with Retry.
   */
  grantsError?: boolean
  onRetry?: () => void
}

interface TeamRow {
  id: string
  name: string
  email: string
  role: string
  isActive: boolean
  grants: OperatorGrant[] | undefined
}

const SCOPE_LABEL: Record<string, string> = {
  tenant: "Tenant",
  workspace: "Workspace",
  project: "Project",
}

function initials(nameOrEmail: string): string {
  const trimmed = nameOrEmail.trim()
  if (!trimmed) return "??"
  const parts = trimmed.split(/\s+/).filter(Boolean)
  if (parts.length >= 2) {
    return ((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? "")).toUpperCase()
  }
  return trimmed.slice(0, 2).toUpperCase()
}

/** Full grant for the tooltip; the chip shows the short, human form. */
function grantTitle(grant: OperatorGrant): string {
  return grant.scope_id
    ? `${grant.role} @ ${grant.scope_kind}:${grant.scope_id}`
    : `${grant.role} @ ${grant.scope_kind}`
}

function scopeLabel(kind: string): string {
  return SCOPE_LABEL[kind] ?? sentenceCase(kind)
}

function buildRows(
  users: TeamUser[] | null | undefined,
  operators: Operator[],
): { rows: TeamRow[]; source: "directory" | "records" } {
  const grantsByEmail = new Map<string, OperatorGrant[] | undefined>()
  for (const op of operators) grantsByEmail.set(op.email.toLowerCase(), op.grants)

  const rows: TeamRow[] = users
    ? users.map((u) => ({
        id: u.user_id,
        name: u.full_name?.trim() || u.email,
        email: u.email,
        role: u.role,
        isActive: u.is_active ?? true,
        grants: grantsByEmail.get(u.email.toLowerCase()),
      }))
    : operators.map((op) => ({
        id: op.operator_id,
        name: op.full_name?.trim() || op.email,
        email: op.email,
        role: op.role,
        isActive: op.is_active,
        grants: op.grants,
      }))

  // Active people first, then alphabetical.
  rows.sort((a, b) => {
    if (a.isActive !== b.isActive) return a.isActive ? -1 : 1
    return a.name.localeCompare(b.name)
  })
  return { rows, source: users ? "directory" : "records" }
}

function peopleCount(n: number): string {
  return `${n} ${n === 1 ? "person" : "people"}`
}

export function OperatorsTable({
  users,
  operators = [],
  isLoading = false,
  maxRows = 6,
  error = null,
  grantsError = false,
  onRetry,
}: OperatorsTableProps) {
  const { rows: allRows, source } = buildRows(users, operators)
  const rows = allRows.slice(0, maxRows)
  const overflow = Math.max(0, allRows.length - rows.length)
  const activeCount = allRows.filter((r) => r.isActive).length
  const showError = !isLoading && !!error && rows.length === 0
  // Rows came from Lupid's records because the directory failed: say so.
  const partial = !isLoading && !!error && rows.length > 0 && source === "records"
  // Directory rows are fine, but nothing is known about their grants.
  const grantsUnknown = !isLoading && grantsError && rows.length > 0 && source === "directory"

  const subtitle = isLoading
    ? "Loading…"
    : showError
      ? "Unavailable"
      : source === "directory"
        ? `${peopleCount(activeCount)} can sign in`
        : `${peopleCount(activeCount)} in Lupid's records`

  return (
    <DashboardCard
      title="Team"
      subtitle={subtitle}
      cta={
        <Link
          href="/tenant/operators"
          className="inline-flex items-center gap-1 text-meta font-medium text-primary hover:underline"
          data-testid="operators-table-cta"
        >
          Manage team
          <ArrowRight className="size-3" aria-hidden />
        </Link>
      }
      testId="operators-table"
    >
      {showError ? (
        <ErrorState
          title={error?.title ?? "Couldn't load your team"}
          description={error?.description}
          details={error?.details}
          onRetry={onRetry}
          className="py-6"
          testId="operators-table-error"
        />
      ) : rows.length === 0 ? (
        <div className="text-body text-fg-secondary" data-testid="operators-table-empty">
          {isLoading ? "Loading your team…" : "No one on the team yet."}
        </div>
      ) : (
        <>
          {partial && (
            <div
              className="mb-2 flex items-center justify-between gap-2 rounded-md border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] px-2.5 py-1.5 text-meta text-[var(--status-warn-fg)]"
              data-testid="operators-table-partial"
              role="status"
            >
              <span>
                Can&apos;t reach the identity provider, so this list may be
                incomplete.
              </span>
              {onRetry && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={onRetry}
                  className="h-6 shrink-0 px-1.5 text-meta"
                  data-testid="operators-table-retry"
                >
                  <RefreshCw className="size-3" aria-hidden />
                  Retry
                </Button>
              )}
            </div>
          )}
          {grantsUnknown && (
            <div
              className="mb-2 flex items-center justify-between gap-2 rounded-md border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] px-2.5 py-1.5 text-meta text-[var(--status-warn-fg)]"
              data-testid="operators-table-grants-error"
              role="status"
            >
              <span>Access grants couldn&apos;t be loaded.</span>
              {onRetry && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={onRetry}
                  className="h-6 shrink-0 px-1.5 text-meta"
                  data-testid="operators-table-grants-retry"
                >
                  <RefreshCw className="size-3" aria-hidden />
                  Retry
                </Button>
              )}
            </div>
          )}
          <ul className="flex flex-col gap-0.5" data-testid="operators-table-rows">
            {rows.map((row) => (
              <li
                key={row.id}
                className="flex items-start gap-3 rounded-md px-2 py-1.5 hover:bg-surface-2"
                data-testid="operator-row"
                data-operator-id={row.id}
              >
                <span
                  className="mt-0.5 inline-flex size-7 shrink-0 items-center justify-center rounded-full bg-surface-2 text-meta font-medium text-fg-secondary"
                  aria-hidden
                >
                  {initials(row.name)}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-body font-medium text-foreground">
                    {row.name}
                  </div>
                  {row.name !== row.email && (
                    <div className="truncate text-meta text-fg-secondary">{row.email}</div>
                  )}
                  {/* LOG-R3 — real access grants from Lupid's records, one
                      compact chip per grant; the tooltip carries the full
                      scope id. No grants → em-dash; grants unknown
                      (records failed) → nothing, the card note says why. */}
                  {row.grants && row.grants.length > 0 ? (
                    <div className="mt-1 flex flex-wrap gap-1" data-testid="operator-grants">
                      {row.grants.map((grant, gi) => (
                        <span
                          key={`${grant.role}-${grant.scope_kind}-${grant.scope_id ?? ""}-${gi}`}
                          data-testid="operator-grant-chip"
                          title={grantTitle(grant)}
                          className="inline-flex items-center rounded border border-border bg-surface-2 px-1.5 py-0 text-meta text-fg-secondary"
                        >
                          {humanizeRole(grant.role)} · {scopeLabel(grant.scope_kind)}
                          {grant.scope_id && (
                            <span className="ml-1 font-mono text-fg-tertiary">
                              {grant.scope_id.slice(0, 8)}
                            </span>
                          )}
                        </span>
                      ))}
                    </div>
                  ) : grantsUnknown ? null : (
                    <div className="mt-0.5 text-meta text-fg-tertiary" data-testid="operator-grants-empty">
                      —
                    </div>
                  )}
                </div>
                <div className="flex shrink-0 flex-col items-end gap-0.5">
                  <span
                    className="inline-flex items-center rounded-full border border-border bg-surface-2 px-2 py-0.5 text-meta font-medium text-fg-secondary"
                    data-testid="operator-role-pill"
                  >
                    {humanizeRole(row.role)}
                  </span>
                  {!row.isActive && (
                    <span
                      className="text-meta text-fg-tertiary"
                      data-testid="operator-inactive"
                      title="Deactivated"
                    >
                      Inactive
                    </span>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {overflow > 0 && (
        <Link
          href="/tenant/operators"
          className="mt-2 inline-block text-meta text-fg-secondary hover:text-foreground hover:underline"
          data-testid="operators-table-overflow"
        >
          + {overflow} more
        </Link>
      )}
    </DashboardCard>
  )
}

/** UI name of the card (same component). */
export const TeamCard = OperatorsTable
