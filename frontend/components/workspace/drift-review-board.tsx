"use client"

/**
 * GOV-4 — workspace cross-agent drift-review board (aggregate + bulk-promote).
 *
 * The observe→declare→enforce drift signal, rolled up across ALL of a
 * workspace's agents so an operator sees drift at a glance AND can promote
 * observed-but-undeclared tools in one action.
 *
 * ── Aggregate fetch (replaces the old N+1) ──────────────────────────────────
 * ONE call: `api.workspaces.declaredToolsDriftSummary(wsId)` →
 * `WorkspaceDriftSummary` (`{ agents:[{ agent_id, project_id, agent_name,
 * candidate_count, candidates[] }], total_candidates, total_agents_with_drift }`).
 * `candidates` are DRIFT-only (observed-but-undeclared; already-declared
 * excluded). The old client-side fan-out (two per-agent queries PER agent) is
 * gone — the backend joins agents→observed-calls server-side and this board
 * renders straight from the response. Gated by `WorkspaceAuditRead`.
 *
 * ── Bulk promote ────────────────────────────────────────────────────────────
 * Per-candidate checkboxes + a per-agent "select all" + a sticky "Promote N
 * selected" bar. Confirm through the shipped `AlertDialog`, then
 * `api.workspaces.bulkPromoteDeclaredTools(wsId, { items })`. On success the
 * drift-summary query invalidates + a toast surfaces `{ promoted, queued,
 * failed }`. CRITICAL: a `queued_awaiting_approval` result is NOT applied —
 * it sits behind `require_two_person`, so its per-agent result renders as
 * "awaiting approval", never "done".
 *
 * Severity colouring routes through `var(--audit-outcome-*)` tokens
 * (`outcomeToken()`), never raw hex: drift present → `flag`, clean → `allow`.
 */

import { useMemo, useState } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { ArrowRight, Check, ShieldAlert, ShieldCheck } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Chip, type ChipTone } from "@/components/chip"
import { api } from "@/lib/api"
import { outcomeToken } from "@/lib/audit-outcome"
import type {
  BulkPromoteItem,
  BulkPromoteOutcome,
  BulkPromoteResult,
  WorkspaceDriftSummaryAgent,
} from "@/lib/types"
import { cn } from "@/lib/utils"

// Drift-severity tokens (semantic, dark-mode-safe). `flag` (amber-family) is
// the "attention" token for drift present; `allow` is the calm/clean token.
const TOKEN_DRIFT = outcomeToken("flag") ?? "var(--ac-dim)"
const TOKEN_CLEAN = outcomeToken("allow") ?? "var(--ac-dim)"

const DRIFT_SUMMARY_KEY = (wsId: string) => ["workspaces", wsId, "drift-summary"] as const

export interface DriftReviewBoardProps {
  /** UUID-validated workspace id (from `useActiveScope().workspaceId`). */
  wsId: string
}

/** Human copy + Chip tone for each per-agent bulk-promote outcome. */
const OUTCOME_META: Record<BulkPromoteOutcome, { label: string; tone: ChipTone }> = {
  // Applied live — the enforced allowlist changed.
  promoted: { label: "promoted", tone: "ok" },
  // NOT applied: sits behind two-person approval. Must never read as done.
  queued_awaiting_approval: { label: "awaiting approval", tone: "warn" },
  forbidden: { label: "forbidden", tone: "danger" },
  rejected: { label: "rejected", tone: "danger" },
  error: { label: "error", tone: "danger" },
}

export function DriftReviewBoard({ wsId }: DriftReviewBoardProps) {
  const qc = useQueryClient()

  // Selection is keyed agent_id → set of selected drift tool names.
  const [selected, setSelected] = useState<Record<string, Set<string>>>({})
  const [confirmOpen, setConfirmOpen] = useState(false)

  const summaryQuery = useQuery({
    queryKey: DRIFT_SUMMARY_KEY(wsId),
    queryFn: () => api.workspaces.declaredToolsDriftSummary(wsId),
    enabled: Boolean(wsId),
    staleTime: 30_000,
    retry: false,
  })

  // Only agents WITH drift candidates are board rows worth acting on. The
  // aggregate already excludes already-declared tools, so `candidates` here is
  // the drift set.
  const driftAgents = useMemo(
    () => (summaryQuery.data?.agents ?? []).filter(a => a.candidate_count > 0),
    [summaryQuery.data],
  )

  const toggleTool = (agentId: string, tool: string) => {
    setSelected(prev => {
      const next = new Set(prev[agentId] ?? [])
      if (next.has(tool)) next.delete(tool)
      else next.add(tool)
      return { ...prev, [agentId]: next }
    })
  }

  const setAgentSelection = (agentId: string, tools: string[]) => {
    setSelected(prev => ({ ...prev, [agentId]: new Set(tools) }))
  }

  // Flatten selection into the bulk-promote wire shape (agents with ≥1 tool).
  const items: BulkPromoteItem[] = useMemo(
    () =>
      Object.entries(selected)
        .map(([agent_id, tools]) => ({ agent_id, tools: [...tools] }))
        .filter(i => i.tools.length > 0),
    [selected],
  )

  const selectedCount = useMemo(
    () => items.reduce((sum, i) => sum + i.tools.length, 0),
    [items],
  )

  const [results, setResults] = useState<BulkPromoteResult[] | null>(null)

  const bulkPromote = useMutation({
    mutationFn: (body: { items: BulkPromoteItem[] }) =>
      api.workspaces.bulkPromoteDeclaredTools(wsId, body),
    onSuccess: (res) => {
      setResults(res.results)
      setSelected({})
      setConfirmOpen(false)
      // Only applied-live promotions changed the enforced allowlist. Queued
      // ones await a second approver, so nothing to re-pull for those — but the
      // summary refetch is harmless + keeps counts fresh either way.
      qc.invalidateQueries({ queryKey: DRIFT_SUMMARY_KEY(wsId) })

      const parts: string[] = []
      if (res.promoted > 0) parts.push(`${res.promoted} promoted`)
      // Distinct wording so queued is never mistaken for applied.
      if (res.queued > 0) parts.push(`${res.queued} awaiting approval`)
      if (res.failed > 0) parts.push(`${res.failed} failed`)
      const summary = parts.length > 0 ? parts.join(" · ") : "No changes"
      if (res.failed > 0 && res.promoted === 0 && res.queued === 0) {
        toast.error("Bulk promote failed", { description: summary })
      } else {
        toast.success("Bulk promote dispatched", { description: summary })
      }
    },
    // Errors surface via `bulkPromote.isError` in the confirm dialog.
  })

  return (
    <div data-testid="drift-review-board" className="space-y-3 pb-20">
      {summaryQuery.isLoading ? (
        <div className="space-y-2" data-testid="drift-review-loading">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="h-14 bg-muted/20 animate-pulse" />
          ))}
        </div>
      ) : summaryQuery.isError ? (
        <p data-testid="drift-review-error" className="text-body text-fg-tertiary italic">
          Failed to load the workspace&apos;s drift summary.
        </p>
      ) : driftAgents.length === 0 ? (
        <DriftEmptyState />
      ) : (
        <>
          {driftAgents.map(agent => (
            <DriftAgentCard
              key={agent.agent_id}
              wsId={wsId}
              agent={agent}
              selected={selected[agent.agent_id] ?? EMPTY_SET}
              result={results?.find(r => r.agent_id === agent.agent_id) ?? null}
              onToggleTool={tool => toggleTool(agent.agent_id, tool)}
              onSelectAll={tools => setAgentSelection(agent.agent_id, tools)}
            />
          ))}
        </>
      )}

      {selectedCount > 0 && (
        <div
          data-testid="drift-bulk-bar"
          className="fixed inset-x-0 bottom-0 z-40 border-t border-border bg-background/95 supports-backdrop-filter:backdrop-blur px-4 py-3"
        >
          <div className="mx-auto flex max-w-5xl items-center justify-between gap-4">
            <span className="text-body text-fg-secondary tabular-nums">
              {selectedCount} tool{selectedCount !== 1 ? "s" : ""} selected across{" "}
              {items.length} agent{items.length !== 1 ? "s" : ""}
            </span>
            <Button
              type="button"
              size="sm"
              data-testid="drift-bulk-promote"
              disabled={bulkPromote.isPending}
              onClick={() => setConfirmOpen(true)}
            >
              {bulkPromote.isPending ? "Promoting…" : `Promote ${selectedCount} selected`}
            </Button>
          </div>
        </div>
      )}

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Promote {selectedCount} tools across {items.length} agents?</AlertDialogTitle>
            <AlertDialogDescription>
              Each promotion routes through the Revisions orchestrator with
              per-agent permission checks. Agents under two-person approval will
              be queued for a second approver rather than applied immediately.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {bulkPromote.isError && (
            <p className="text-meta text-rose-600 dark:text-rose-400">
              {bulkPromote.error instanceof Error ? bulkPromote.error.message : "Bulk promote failed."}
            </p>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              data-testid="drift-bulk-promote-confirm"
              disabled={bulkPromote.isPending || items.length === 0}
              onClick={() => bulkPromote.mutate({ items })}
            >
              {bulkPromote.isPending ? "Promoting…" : "Promote"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

const EMPTY_SET: Set<string> = new Set()

function DriftEmptyState() {
  return (
    <div
      data-testid="drift-review-empty"
      className="flex flex-col items-center gap-2 border border-border bg-card px-6 py-10 text-center"
    >
      <ShieldCheck className="size-6 text-fg-tertiary" strokeWidth={1.5} />
      <p className="text-body font-medium text-fg-secondary">No drift across this workspace&apos;s agents</p>
      <p className="text-meta text-fg-tertiary max-w-sm leading-relaxed">
        Every agent&apos;s observed tools are within its declared allowlist — or
        no agents are enrolled here yet. Quiet is good.
      </p>
    </div>
  )
}

interface DriftAgentCardProps {
  wsId: string
  agent: WorkspaceDriftSummaryAgent
  selected: Set<string>
  result: BulkPromoteResult | null
  onToggleTool: (tool: string) => void
  onSelectAll: (tools: string[]) => void
}

function DriftAgentCard({ wsId, agent, selected, result, onToggleTool, onSelectAll }: DriftAgentCardProps) {
  const { agent_id: agentId, project_id: pId, agent_name: agentName, candidates } = agent
  const severityToken = TOKEN_DRIFT

  const allTools = useMemo(() => candidates.map(c => c.tool), [candidates])
  const allSelected = allTools.length > 0 && allTools.every(t => selected.has(t))

  // The per-agent surface where an operator can review the full context.
  const reviewHref = `/workspaces/${wsId}/projects/${pId}/agent`
  const outcomeMeta = result ? OUTCOME_META[result.outcome] : null

  return (
    <div
      data-testid={`drift-review-row-${agentId}`}
      data-drift="true"
      className="border border-border bg-card"
    >
      <div className="flex items-center gap-2.5 border-b border-border/30 px-3 py-2.5">
        <span aria-hidden className="block size-2 shrink-0" style={{ background: severityToken }} />
        <div className="flex min-w-0 flex-col">
          <span className="text-body font-medium text-fg-secondary truncate">{agentName}</span>
          <code className="text-meta font-mono text-fg-tertiary truncate">{agentId.slice(0, 12)}…</code>
        </div>

        <span
          data-testid={`drift-review-count-${agentId}`}
          className="ml-3 inline-flex items-center gap-1 px-1.5 py-px text-meta font-medium tabular-nums"
          style={{ color: TOKEN_DRIFT }}
        >
          <ShieldAlert className="size-3" />
          {agent.candidate_count.toLocaleString()} drift
        </span>

        {outcomeMeta && (
          <Chip
            tone={outcomeMeta.tone}
            withDot
            data-testid="drift-bulk-result"
            data-agent={agentId}
            data-outcome={result?.outcome}
            className="ml-auto"
          >
            {outcomeMeta.label}
          </Chip>
        )}

        <div className={cn("flex items-center gap-3 shrink-0", !outcomeMeta && "ml-auto")}>
          <label className="flex cursor-pointer items-center gap-1.5 text-meta text-fg-tertiary">
            <input
              type="checkbox"
              data-testid="drift-bulk-select-all"
              data-agent={agentId}
              aria-label={`Select all drift tools for ${agentName}`}
              checked={allSelected}
              onChange={e => onSelectAll(e.target.checked ? allTools : [])}
              className="size-3.5 accent-amber-500"
            />
            Select all
          </label>
          <Link
            href={reviewHref}
            data-testid={`drift-review-link-${agentId}`}
            aria-label={`Review drift for ${agentName}`}
            className="inline-flex shrink-0 items-center gap-1 text-meta font-medium text-primary hover:underline"
          >
            Review <ArrowRight className="size-3.5" />
          </Link>
        </div>
      </div>

      <ul className="divide-y divide-border/20">
        {candidates.map(c => {
          const isSelected = selected.has(c.tool)
          return (
            <li
              key={c.tool}
              className="flex items-center gap-2.5 px-3 py-2"
              data-testid={`drift-candidate-row-${agentId}-${c.tool}`}
            >
              <button
                type="button"
                role="checkbox"
                aria-checked={isSelected}
                aria-label={`Select ${c.tool} to promote`}
                data-testid="drift-candidate-checkbox"
                data-agent={agentId}
                data-tool={c.tool}
                onClick={() => onToggleTool(c.tool)}
                className={cn(
                  "flex size-4 shrink-0 items-center justify-center border transition-colors",
                  isSelected
                    ? "border-amber-500 bg-amber-500 text-white"
                    : "border-border bg-transparent hover:border-amber-500/60",
                )}
              >
                {isSelected && <Check className="size-3" />}
              </button>

              <code className="min-w-0 flex-1 truncate text-body font-mono font-medium text-fg-secondary">
                {c.tool}
              </code>

              <span className="shrink-0 text-meta tabular-nums text-fg-tertiary">
                {c.event_count.toLocaleString()} call{c.event_count !== 1 ? "s" : ""}
              </span>
              {c.denied_count > 0 && (
                <span className="shrink-0 px-1.5 py-px text-meta font-medium bg-rose-500/10 text-rose-700 dark:text-rose-400">
                  {c.denied_count.toLocaleString()} denied
                </span>
              )}
            </li>
          )
        })}
      </ul>
    </div>
  )
}
