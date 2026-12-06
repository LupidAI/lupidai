"use client"

/**
 * Top gaps — the governance categories that pull the score down, worst
 * first, each with the one place to go and fix it (UX-59, principle 4:
 * every mention deep-links to the concept's home).
 *
 * Where the fix is per-agent (tool declaration, policy, approvals, …) the
 * link goes to the first agent missing it, via the `/agents/[id]` resolver,
 * using the agent-gaps endpoint. Tenant-wide fixes link to their settings
 * page (data classification → /tenant/settings/classifications).
 */

import Link from "next/link"
import { ArrowRight, Target } from "lucide-react"

import { EmptyState } from "@/components/empty-state"
import { SectionCard } from "@/components/section-card"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { humanizeIdentifier } from "@/lib/humanize"
import type { AgentGap, GovernanceCategoryScore, GovernanceScore } from "@/lib/types"

import { COMPLIANCE_LABEL, categoryIntent } from "./compliance-status"

/** Which AgentGap flag tells us an agent is missing this category. */
const AGENT_FLAG: Partial<Record<string, keyof AgentGap>> = {
  audit_trail: "audit_trail",
  policy_enforcement: "policy_enforced",
  revocation_capability: "revocation_ready",
  human_oversight: "hitl_configured",
  data_classification: "data_classified",
  tool_declaration: "tools_declared",
}

/** Tenant-wide homes for a category's fix (win over the per-agent link). */
const TENANT_FIX: Partial<Record<string, { label: string; href: string }>> = {
  data_classification: { label: "Set up data classes", href: "/tenant/settings/classifications" },
  error_handling: { label: "Review governance settings", href: "/tenant/settings/governance" },
}

/** What to do on the agent page, per category. */
const AGENT_FIX_VERB: Partial<Record<string, string>> = {
  audit_trail: "Check activity on",
  policy_enforcement: "Add a policy for",
  revocation_capability: "Review revocation for",
  human_oversight: "Add approvals for",
  tool_declaration: "Declare tools for",
}

export interface GapFix {
  label: string
  href: string
  /** "+N more agents" style footnote. */
  note?: string
}

export function gapFixFor(categoryId: string, agents: AgentGap[] | undefined): GapFix | null {
  const tenant = TENANT_FIX[categoryId]
  if (tenant) return tenant
  const flag = AGENT_FLAG[categoryId]
  if (!flag || !agents) return null
  const missing = agents.filter((a) => a[flag] === false)
  const first = missing[0]
  if (!first) return null
  const verb = AGENT_FIX_VERB[categoryId] ?? "Open"
  const more = missing.length - 1
  return {
    label: `${verb} ${agentDisplayName(first)}`,
    href: `/agents/${encodeURIComponent(first.agent_id)}`,
    note: more > 0 ? `+${more} more agent${more === 1 ? "" : "s"}` : undefined,
  }
}

/**
 * An agent's human name for copy: principal prefixes (`device:`, `sdk:`)
 * are stripped (principle 7, names not IDs); never the raw agent id.
 */
export function agentDisplayName(agent: Pick<AgentGap, "agent_name">): string {
  return humanizeIdentifier(agent.agent_name) || "this agent"
}

/**
 * The one list of gaps: every category not Met, worst first. The page
 * header's brief and the Top gaps card both derive from this, so they
 * always name the same categories and the same count.
 */
export function topGapCategories(score: GovernanceScore | undefined): GovernanceCategoryScore[] {
  return [...(score?.categories ?? [])]
    .filter((c) => categoryIntent(c.status, c.coverage_pct) !== "ok")
    .sort((a, b) => a.coverage_pct - b.coverage_pct)
}

/** "A", "A and B", "A, B and C", "A, B, C and 2 more". */
export function listLabels(labels: string[], max = 3): string {
  if (labels.length === 0) return ""
  if (labels.length === 1) return labels[0]
  if (labels.length <= max) return `${labels.slice(0, -1).join(", ")} and ${labels[labels.length - 1]}`
  return `${labels.slice(0, max).join(", ")} and ${labels.length - max} more`
}

/** The header sentence for the gap list (same items, same count as Top gaps). */
export function gapSummarySentence(gaps: GovernanceCategoryScore[]): string {
  if (gaps.length === 0) return "Every category meets its threshold."
  const names = listLabels(gaps.map((g) => g.label))
  if (gaps.length === 1) return `1 category is below threshold: ${names}.`
  return `${gaps.length} categories are below threshold: ${names}.`
}

export function TopGaps({
  score,
  agents,
  loading = false,
  limit = 5,
  className,
}: {
  score: GovernanceScore | undefined
  agents: AgentGap[] | undefined
  loading?: boolean
  limit?: number
  className?: string
}) {
  const gaps = topGapCategories(score)
  const shown = gaps.slice(0, limit)

  return (
    <SectionCard
      title="Top gaps"
      icon={Target}
      testId="compliance-top-gaps"
      description="Categories below their threshold, worst first, with where to fix each."
      meta={!loading && gaps.length > 0 ? <span className="tabular-nums">{gaps.length}</span> : undefined}
      className={className}
    >
      {loading ? (
        <div className="space-y-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-14 w-full" />
          ))}
        </div>
      ) : shown.length === 0 ? (
        <EmptyState
          tone="success"
          variant="inline"
          title="No gaps"
          description="Every governance category meets its threshold for this window."
          testId="compliance-top-gaps-empty"
        />
      ) : (
        <ul className="divide-y divide-border">
          {shown.map((c) => {
            const intent = categoryIntent(c.status, c.coverage_pct)
            const fix = gapFixFor(c.id, agents)
            const rec = c.recommendations[0] ? plainRecommendation(c.recommendations[0]) : undefined
            return (
              <li
                key={c.id}
                className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
                data-testid={`compliance-gap-${c.id}`}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-body font-medium text-foreground">{c.label}</span>
                    <StatusBadge intent={intent} label={COMPLIANCE_LABEL[intent]} />
                    <span className="text-meta tabular-nums text-fg-tertiary">
                      {Math.round(c.coverage_pct)}% covered · {formatPoints(c.score)}/{formatPoints(c.max_score)} points
                    </span>
                  </div>
                  {rec && <p className="mt-1 line-clamp-2 text-meta text-fg-secondary">{rec}</p>}
                </div>
                {fix && (
                  <div className="flex shrink-0 flex-col items-start gap-0.5 sm:items-end">
                    <Link
                      href={fix.href}
                      data-testid={`compliance-gap-${c.id}-link`}
                      className="inline-flex items-center gap-1 text-body font-medium text-primary hover:underline"
                    >
                      {fix.label}
                      <ArrowRight aria-hidden className="size-3.5" />
                    </Link>
                    {fix.note && <span className="text-meta text-fg-tertiary">{fix.note}</span>}
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </SectionCard>
  )
}

/** Backend advice names fields in snake_case ("Add data_classes …"); read them as words. */
export function plainRecommendation(text: string): string {
  return text.replace(/\b([a-z]+(?:_[a-z]+)+)\b/g, (m) => m.replace(/_/g, " "))
}

function formatPoints(n: number): string {
  return Number.isInteger(n) ? String(n) : n.toFixed(1)
}
