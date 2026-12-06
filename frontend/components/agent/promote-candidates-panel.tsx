"use client"

/**
 * "Tools to declare" card (GOVERNED-CAPABILITY-LIFECYCLE Phase 1; UX overhaul
 * W5-T2).
 *
 * The operator-gated observe→declare loop. Lists the agent's observed tool
 * calls, each tagged "Declared" (already in the `declared_tools` allowlist) or
 * "Not declared" (drift). The rows come from `useObservedToolCalls`, the same
 * query as the "Observed tool calls" card, so both cards always agree.
 *
 * Project admins can select undeclared tools and declare them; the write goes
 * through change review, so the response is a `ProposalOutcome` envelope
 * (applied now OR queued for approval), handled by `handleProposalOutcome`.
 * On the applied path the shared query refetches and the sibling granted/agent
 * queries invalidate so declared tools flip from "Not declared" to "Declared".
 *
 * Data: `api.agents.declaredToolsCandidates` (ProjectAuditRead) +
 * `api.agents.promoteDeclaredTools` (ProjectAgentConfigure). Backend handlers
 * `list_declared_tool_candidates_scoped` / `promote_declared_tools_scoped`
 * (`crates/agentum-api/src/routes/agents.rs`).
 */

import { useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Check, ListChecks } from "lucide-react"

import { Button } from "@/components/ui/button"
import { PermissionGate } from "@/components/permission-gate"
import { SectionCard } from "@/components/section-card"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { observedToolCallsQueryKey, useObservedToolCalls } from "@/hooks/use-observed-tool-calls"
import { cn } from "@/lib/utils"

export interface PromoteCandidatesPanelProps {
  wsId: string
  pId: string
  agentId: string
  /** Only fetch when the Overview tab is the active surface. */
  enabled: boolean
}

export function PromoteCandidatesPanel({ wsId, pId, agentId, enabled }: PromoteCandidatesPanelProps) {
  const qc = useQueryClient()
  // Set of selected undeclared tool names pending declaration.
  const [selected, setSelected] = useState<Set<string>>(new Set())

  const { tools: candidates, count, driftCount, isLoading, error } = useObservedToolCalls(
    wsId,
    pId,
    agentId,
    { enabled },
  )

  const toggle = (tool: string) => {
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(tool)) next.delete(tool)
      else next.add(tool)
      return next
    })
  }

  const promote = useMutation({
    mutationFn: (tools: string[]) => api.agents.promoteDeclaredTools(wsId, pId, agentId, tools),
    onSuccess: (res) => {
      const n = res.promoted.length
      handleProposalOutcome(res.revision ?? null, {
        wsId,
        pId,
        verbApplied: `Declared ${n} tool${n !== 1 ? "s" : ""}`,
        verbQueued: `Declaring ${n} tool${n !== 1 ? "s" : ""} is waiting for approval`,
        // Only re-pull / flip to declared when the change actually shipped.
        // On the queued path nothing is enforced yet, so the tools stay
        // undeclared until the second approver acts.
        onApplied: () => {
          qc.invalidateQueries({ queryKey: observedToolCallsQueryKey(wsId, pId, agentId) })
          qc.invalidateQueries({ queryKey: ["audit", "customer-tools", wsId, pId, agentId] })
          qc.invalidateQueries({ queryKey: ["mcp", "agent-servers", wsId, pId, agentId] })
          qc.invalidateQueries({ queryKey: ["agents", wsId, pId] })
        },
        onAny: () => setSelected(new Set()),
      })
    },
    // Errors surface inline below via `promote.isError` / `promote.error`.
  })

  const selectedList = useMemo(() => [...selected], [selected])

  return (
    <SectionCard
      testId="promote-candidates-panel"
      title="Tools to declare"
      icon={ListChecks}
      meta={
        count > 0 ? (
          <>
            {driftCount > 0 && (
              <StatusBadge
                intent="warn"
                label={`${driftCount} not declared`}
                testId="drift-count"
              />
            )}
            <span className="tabular-nums">{count} observed</span>
          </>
        ) : undefined
      }
      info={
        <div className="space-y-2">
          <p>
            Every tool this agent called, checked against its declared tools (the allowlist the
            policy engine enforces).
          </p>
          <p>
            <span className="font-medium text-foreground">Not declared</span> means the agent
            called a tool it never declared. Review it, then declare it to add it to the
            allowlist. Changes here are reviewed like policy changes.
          </p>
        </div>
      }
    >
      {isLoading ? (
        <div className="space-y-1.5" data-testid="promote-candidates-loading">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="h-8 rounded-md bg-muted/40 animate-pulse" />
          ))}
        </div>
      ) : error ? (
        <p data-testid="promote-candidates-error" className="text-body text-fg-secondary">
          Couldn&apos;t load tools to declare.
        </p>
      ) : candidates.length === 0 ? (
        <p data-testid="promote-candidates-empty" className="text-body text-fg-secondary">
          No tool calls observed yet, so there is nothing to declare.
        </p>
      ) : (
        <div className="space-y-3">
          <ul className="divide-y divide-border" data-testid="promote-candidates-list">
            {candidates.map(c => {
              const isSelected = selected.has(c.tool)
              return (
                <li
                  key={c.tool}
                  data-testid={`promote-candidate-${c.tool}`}
                  data-drift={c.drift || undefined}
                  className="flex items-center gap-3 py-2 first:pt-0 last:pb-0"
                >
                  {/* Undeclared tools are selectable by project admins.
                      Declared tools are not (already in the allowlist). */}
                  {c.drift && (
                    <PermissionGate minRole="admin">
                      <button
                        type="button"
                        role="checkbox"
                        aria-checked={isSelected}
                        aria-label={`Select ${c.tool} to declare`}
                        data-testid={`promote-select-${c.tool}`}
                        onClick={() => toggle(c.tool)}
                        className={cn(
                          "flex size-4 shrink-0 items-center justify-center rounded-sm border transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                          isSelected
                            ? "border-primary bg-primary text-primary-foreground"
                            : "border-border bg-transparent hover:border-primary/60",
                        )}
                      >
                        {isSelected && <Check className="size-3" />}
                      </button>
                    </PermissionGate>
                  )}

                  <code className="min-w-0 truncate font-mono text-body text-foreground">{c.tool}</code>

                  {c.drift ? (
                    <StatusBadge
                      intent="warn"
                      label="Not declared"
                      testId={`promote-tag-drift-${c.tool}`}
                    />
                  ) : (
                    <StatusBadge
                      intent="ok"
                      label="Declared"
                      testId={`promote-tag-declared-${c.tool}`}
                    />
                  )}

                  <span className="ml-auto flex shrink-0 items-center gap-3">
                    <span className="text-meta tabular-nums text-fg-secondary">
                      {c.event_count.toLocaleString()} call{c.event_count !== 1 ? "s" : ""}
                    </span>
                    {c.denied_count > 0 && (
                      <StatusBadge
                        domain="outcome"
                        value="blocked"
                        label={`${c.denied_count.toLocaleString()} blocked`}
                        testId={`promote-candidate-denied-${c.tool}`}
                      />
                    )}
                    <span className="hidden text-meta tabular-nums text-fg-tertiary sm:inline">
                      {fmtDateTime(c.last_seen_at)}
                    </span>
                  </span>
                </li>
              )
            })}
          </ul>

          {promote.isError && (
            <p data-testid="promote-error" className="text-meta text-destructive">
              {promote.error instanceof Error ? promote.error.message : "Couldn't declare the selected tools."}
            </p>
          )}

          {driftCount > 0 && (
            <PermissionGate minRole="admin">
              <div className="flex items-center justify-between gap-3 border-t border-border pt-3">
                <span className="text-meta tabular-nums text-fg-secondary">
                  {selectedList.length > 0
                    ? `${selectedList.length} selected`
                    : "Select undeclared tools to declare them"}
                </span>
                <Button
                  type="button"
                  size="sm"
                  data-testid="promote-selected-btn"
                  disabled={selectedList.length === 0 || promote.isPending}
                  onClick={() => promote.mutate(selectedList)}
                >
                  {promote.isPending ? "Declaring…" : "Declare selected"}
                </Button>
              </div>
            </PermissionGate>
          )}
        </div>
      )}
    </SectionCard>
  )
}
