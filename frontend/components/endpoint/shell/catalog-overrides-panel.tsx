"use client"

/**
 * Tenant settings → Governance → Shell command catalog overrides (Task D).
 *
 * Lets the highest-privileged operator (tenant Owner / SuperAdmin — enforced
 * server-side against role grants) change a command's approval tier:
 *   - raising risk applies immediately;
 *   - lowering risk, or classifying an uncatalogued command, needs a reason
 *     and becomes a revision that a second approver signs;
 *   - never-allowed (hard-floor) commands are locked.
 * Overrides change only the approval tier, never the parser's flag safety
 * rules — uncatalogued commands get no flag protection, and the UI says so.
 */

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Lock, Loader2, Search } from "lucide-react"

import { Button } from "@/components/ui/button"
import { api } from "@/lib/api"
import { fmtRelative } from "@/lib/format"
import {
  TIER_LABEL,
  humanAction,
  normalizeOverrideLookup,
  type OverrideRow,
  type OverrideView,
  type OverrideWriteResponse,
  type ShellTier,
} from "@/lib/shell-commands"
import { Eyebrow, TierBadge } from "./shell-ui"

const RANK: Record<ShellTier, number> = { low: 0, medium: 1, high: 2, unknown: 3 }
type SettableTier = "low" | "medium" | "high"
const SETTABLE: SettableTier[] = ["low", "medium", "high"]

export const OVERRIDES_QUERY_KEY = ["tenant", "shell-catalog", "overrides"] as const

/** A change needs a reason (and approval) unless it strictly raises risk. */
export function overrideNeedsApproval(current: ShellTier, next: SettableTier): boolean {
  if (current === "unknown") return true
  return RANK[next] < RANK[current]
}

function OutcomeNote({ res }: { res: OverrideWriteResponse }) {
  if (res.outcome === "queued")
    return (
      <p role="status" className="text-meta" style={{ color: "var(--audit-outcome-flag)" }} data-testid="override-outcome-queued">
        Waiting for a second approver — not in effect yet
        {res.revision_id ? ` (revision ${res.revision_id.slice(0, 8)})` : ""}.
      </p>
    )
  if (res.outcome === "applied")
    return (
      <p role="status" className="text-meta" style={{ color: "var(--audit-outcome-allow)" }} data-testid="override-outcome-applied">
        Applied.
      </p>
    )
  return (
    <p role="status" className="text-meta text-muted-foreground" data-testid="override-outcome-unchanged">
      No change — that is already the tier.
    </p>
  )
}

/** Tier + reason editor for one action (existing override or a new lookup). */
function OverrideEditor({
  action,
  current,
  catalogTier,
  hasOverride,
  onCancel,
  onWritten,
}: {
  action: string
  current: ShellTier
  catalogTier: ShellTier
  /** An override row exists (so "Reset to catalog" applies), incl. uncatalogued commands. */
  hasOverride: boolean
  onCancel?: () => void
  /** Called after a successful write so the caller can re-read the view. */
  onWritten?: () => void
}) {
  const qc = useQueryClient()
  const [tier, setTier] = useState<SettableTier>(current === "unknown" ? "high" : (current as SettableTier))
  const [reason, setReason] = useState("")
  const approval = overrideNeedsApproval(current, tier)
  const unchanged = current !== "unknown" && tier === current

  const put = useMutation({
    mutationFn: () => api.shellCatalog.putOverride(action, { tier, ...(reason.trim() ? { reason: reason.trim() } : {}) }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: OVERRIDES_QUERY_KEY })
      onWritten?.()
    },
  })
  const del = useMutation({
    mutationFn: () => api.shellCatalog.deleteOverride(action, reason.trim() ? { reason: reason.trim() } : {}),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: OVERRIDES_QUERY_KEY })
      onWritten?.()
    },
  })
  const resetNeedsApproval = catalogTier !== "unknown" && RANK[catalogTier] < RANK[current]
  const fieldId = `override-${action.replace(/[^a-zA-Z0-9]/g, "_")}`

  return (
    <div className="space-y-2" data-testid="override-editor">
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex flex-col gap-1 text-meta text-muted-foreground" htmlFor={`${fieldId}-tier`}>
          New tier
          <select
            id={`${fieldId}-tier`}
            value={tier}
            onChange={e => setTier(e.target.value as SettableTier)}
            data-testid="override-tier-select"
            className="border border-border bg-background px-2 py-1 text-body text-foreground"
          >
            {SETTABLE.map(t => (
              <option key={t} value={t}>
                {TIER_LABEL[t]}
              </option>
            ))}
          </select>
        </label>
        <span className="pb-1 text-meta text-muted-foreground" data-testid="override-routing">
          {unchanged
            ? "Same as now."
            : !approval
              ? "Raises risk — applies immediately."
              : current === "medium" && tier === "low"
                ? "Lowers risk — needs a reason and approval. In single-operator mode a tenant Owner can self-approve Medium → Low."
                : "Lowers risk — needs a reason and a second approver (only Medium → Low can be self-approved, in single-operator mode)."}
        </span>
      </div>
      <label className="flex flex-col gap-1 text-meta text-muted-foreground" htmlFor={`${fieldId}-reason`}>
        <span data-testid="override-reason-label">
          Reason {approval && !unchanged ? "(required)" : "(optional)"}
        </span>
        <textarea
          id={`${fieldId}-reason`}
          value={reason}
          onChange={e => setReason(e.target.value)}
          maxLength={2000}
          rows={2}
          data-testid="override-reason"
          className="border border-border bg-background px-2 py-1 text-body text-foreground"
          placeholder="Why this command's risk differs here (shown to approvers and in the audit log)"
        />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          onClick={() => put.mutate()}
          disabled={put.isPending || unchanged || (approval && !reason.trim())}
          data-testid="override-save"
        >
          {put.isPending && <Loader2 className="mr-1.5 size-3.5 animate-spin" />}
          {approval ? "Request approval" : "Apply"}
        </Button>
        {onCancel && (
          <Button size="sm" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
        )}
        {hasOverride && (
          <Button
            size="sm"
            variant="outline"
            onClick={() => del.mutate()}
            disabled={del.isPending || (resetNeedsApproval && !reason.trim())}
            data-testid="override-reset"
            title={resetNeedsApproval ? "Restoring the catalog tier lowers risk — needs a reason and approval" : undefined}
          >
            Reset to catalog ({catalogTier === "unknown" ? "unclassified" : TIER_LABEL[catalogTier]})
          </Button>
        )}
      </div>
      {put.data && <OutcomeNote res={put.data} />}
      {del.data && <OutcomeNote res={del.data} />}
      {(put.isError || del.isError) && (
        <p role="alert" className="text-meta" style={{ color: "var(--audit-outcome-deny)" }} data-testid="override-error">
          {((put.error ?? del.error) as Error).message}
        </p>
      )}
    </div>
  )
}

function LookupForm() {
  const [action, setAction] = useState("")
  const [view, setView] = useState<OverrideView | null>(null)
  const lookup = useMutation({
    // G-2: accept a bare command ("journalctl") or "bin verb" ("kubectl get")
    // — the same shapes the catalog browser's search already takes as plain
    // text — and normalise to the `tool:…` action id the backend expects.
    // An already-prefixed `tool:…` id (power users, or a retry from
    // `onWritten` below) passes through unchanged.
    mutationFn: (a: string) => api.shellCatalog.getOverride(normalizeOverrideLookup(a)),
    onSuccess: v => setView(v),
  })
  const normalized = action.trim()
  return (
    <div className="space-y-3 border border-border px-3 py-3" data-testid="override-lookup">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={e => {
          e.preventDefault()
          setView(null)
          if (normalized) lookup.mutate(normalized)
        }}
      >
        <label htmlFor="override-lookup-input" className="sr-only">
          Command action id
        </label>
        <input
          id="override-lookup-input"
          value={action}
          onChange={e => setAction(e.target.value)}
          placeholder="journalctl  ·  kubectl get  ·  tool:bash:kubectl:get"
          spellCheck={false}
          data-testid="override-lookup-input"
          className="min-w-0 flex-1 border border-border bg-background px-2.5 py-1.5 font-mono text-body"
        />
        <Button type="submit" size="sm" variant="outline" disabled={!normalized || lookup.isPending} data-testid="override-lookup-go">
          <Search className="mr-1.5 size-3.5" /> Look up
        </Button>
      </form>
      {lookup.isError && (
        <p role="alert" className="text-meta" style={{ color: "var(--audit-outcome-deny)" }} data-testid="override-lookup-error">
          {(lookup.error as Error).message}
        </p>
      )}
      {view && (
        <div className="space-y-2" data-testid="override-lookup-result">
          <div className="flex flex-wrap items-center gap-2">
            <code className="font-mono text-body font-medium">{humanAction(view.action)}</code>
            <TierBadge tier={view.tier} customized={view.customized} />
            <span className="text-meta text-muted-foreground">catalog: {TIER_LABEL[view.catalog_tier]}</span>
          </div>
          {view.hard_floor ? (
            <p className="flex items-center gap-1.5 text-meta" data-testid="override-hard-floor-locked">
              <Lock className="size-3.5" aria-hidden /> Never-allowed command — its tier can&apos;t be changed.
            </p>
          ) : (
            <>
              {!view.flag_protection && (
                <p className="text-meta" style={{ color: "var(--audit-outcome-flag)" }} data-testid="override-no-flag-protection">
                  Not in the catalog: the parser doesn&apos;t check this command&apos;s flags, so any flag it accepts will
                  be allowed once permitted.
                </p>
              )}
              <OverrideEditor
                action={view.action}
                current={view.tier}
                catalogTier={view.catalog_tier}
                hasOverride={view.customized}
                onWritten={() => lookup.mutate(view.action)}
              />
            </>
          )}
        </div>
      )}
    </div>
  )
}

export function CatalogOverridesPanel() {
  const [editing, setEditing] = useState<string | null>(null)
  const q = useQuery({
    queryKey: OVERRIDES_QUERY_KEY,
    // G-1: the non-throwing variant so this panel's Owner-only 403 degrades
    // in place instead of tripping the global `<AccessDeniedBoundary>` and
    // taking over the whole Governance page (switches included).
    queryFn: () => api.shellCatalog.listOverridesSafe(),
    retry: false,
  })
  const denied = q.data?.restricted === true

  return (
    <section className="space-y-3 border border-border bg-card p-4" data-testid="catalog-overrides-panel" aria-labelledby="catalog-overrides-title">
      <div className="space-y-1">
        <Eyebrow>Endpoint shell commands</Eyebrow>
        <h2 id="catalog-overrides-title" className="font-medium">
          Command catalog overrides
        </h2>
        <p className="text-sm text-muted-foreground">
          Change how risky a shell command is treated in approvals. Raising risk is immediate; lowering it needs a
          reason and a second approver. Never-allowed commands can&apos;t be changed, and overrides never relax the
          parser&apos;s flag checks.
        </p>
      </div>

      {q.isLoading ? (
        <div className="h-16 animate-pulse bg-muted/40" data-testid="catalog-overrides-loading" />
      ) : denied ? (
        <p className="text-sm text-muted-foreground" data-testid="catalog-overrides-denied">
          Only a tenant Owner can view and change catalog overrides.
        </p>
      ) : q.isError ? (
        <p role="alert" className="text-sm" style={{ color: "var(--audit-outcome-deny)" }} data-testid="catalog-overrides-error">
          Couldn&apos;t load overrides. {(q.error as Error).message}
        </p>
      ) : (
        <>
          {(q.data?.overrides ?? []).length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="catalog-overrides-empty">
              No overrides — every command uses its catalog tier (catalog {q.data?.catalog_version}).
            </p>
          ) : (
            <ul className="divide-y divide-border/50 border border-border" data-testid="catalog-overrides-list">
              {(q.data?.overrides ?? []).map((o: OverrideRow) => (
                <li key={o.action} className="space-y-2 px-3 py-2" data-testid={`catalog-override-${o.action}`}>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <code className="font-mono text-body font-medium">{humanAction(o.action)}</code>
                    <TierBadge tier={o.tier} customized />
                    <span className="text-meta text-muted-foreground">was {TIER_LABEL[o.catalog_tier]}</span>
                    <span className="ml-auto text-meta text-muted-foreground">
                      {o.created_by} · <time dateTime={o.updated_at}>{fmtRelative(o.updated_at)}</time>
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 text-meta"
                      onClick={() => setEditing(editing === o.action ? null : o.action)}
                      aria-expanded={editing === o.action}
                      data-testid={`catalog-override-edit-${o.action}`}
                    >
                      Change
                    </Button>
                  </div>
                  {o.reason && <p className="text-meta text-muted-foreground">“{o.reason}”</p>}
                  {editing === o.action && (
                    <OverrideEditor
                      action={o.action}
                      current={o.tier}
                      catalogTier={o.catalog_tier}
                      hasOverride
                      onCancel={() => setEditing(null)}
                    />
                  )}
                </li>
              ))}
            </ul>
          )}
          <div className="space-y-1.5">
            <Eyebrow>Change a command&apos;s tier</Eyebrow>
            <LookupForm />
          </div>
        </>
      )}
    </section>
  )
}
