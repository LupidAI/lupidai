"use client"

/**
 * ScoreGaugeVertical — the compliance dashboard's lead: the governance
 * score ring plus the scoring categories as a list (label, points,
 * coverage bar).
 *
 * Colours use the shared Met / Partial / Not met scale and status tokens
 * (`compliance-status.ts`) — the same scale as the framework matrix and the
 * crosswalk arcs. Hovering a row emits `onCategoryHover(id)` so the page
 * can highlight that category in the crosswalk.
 */

import { Skeleton } from "@/components/ui/skeleton"
import type { GovernanceScore } from "@/lib/types"

import { COMPLIANCE_LABEL, categoryIntent, pctIntent, statusVar } from "./compliance-status"

interface ScoreGaugeVerticalProps {
  score: GovernanceScore | undefined
  loading?: boolean
  onCategoryHover?: (categoryId: string | null) => void
}

const RING_SIZE = 180
const RING_STROKE = 12
const RING_R = (RING_SIZE - RING_STROKE) / 2
const RING_CIRC = 2 * Math.PI * RING_R

export function ScoreGaugeVertical({ score, loading = false, onCategoryHover }: ScoreGaugeVerticalProps) {
  if (loading) {
    return (
      <div className="space-y-4" data-testid="compliance-score-loading">
        <div className="flex justify-center">
          <Skeleton className="rounded-full" style={{ width: RING_SIZE, height: RING_SIZE }} />
        </div>
        {Array.from({ length: 5 }).map((_, i) => (
          <Skeleton key={i} className="h-8 w-full" />
        ))}
      </div>
    )
  }
  if (!score) {
    return <p className="text-body text-fg-secondary">No score for this window yet.</p>
  }

  const dashLen = RING_CIRC * (Math.max(0, Math.min(100, score.score)) / 100)
  const dashGap = RING_CIRC - dashLen
  const ringIntent = pctIntent(score.score)

  return (
    <div className="space-y-4">
      <div className="flex flex-col items-center gap-2">
        <svg
          width={RING_SIZE}
          height={RING_SIZE}
          viewBox={`0 0 ${RING_SIZE} ${RING_SIZE}`}
          role="img"
          aria-label={`Governance score ${score.score} out of 100, grade ${score.grade}`}
          className="text-foreground"
          data-testid="compliance-score-gauge"
          data-intent={ringIntent}
        >
          <circle
            cx={RING_SIZE / 2}
            cy={RING_SIZE / 2}
            r={RING_R}
            stroke="currentColor"
            strokeOpacity="0.1"
            strokeWidth={RING_STROKE}
            fill="none"
          />
          <circle
            cx={RING_SIZE / 2}
            cy={RING_SIZE / 2}
            r={RING_R}
            strokeWidth={RING_STROKE}
            fill="none"
            strokeLinecap="round"
            strokeDasharray={`${dashLen} ${dashGap}`}
            // Start at 12 o'clock and progress clockwise.
            transform={`rotate(-90 ${RING_SIZE / 2} ${RING_SIZE / 2})`}
            style={{ stroke: statusVar(ringIntent), transition: "stroke-dasharray 600ms ease-out" }}
          />
          <text
            x={RING_SIZE / 2}
            y={RING_SIZE / 2 - 2}
            fontSize={44}
            textAnchor="middle"
            dominantBaseline="middle"
            className="fill-foreground font-light tabular-nums"
          >
            {score.score}
          </text>
          <text
            x={RING_SIZE / 2}
            y={RING_SIZE / 2 + 30}
            fontSize={13}
            textAnchor="middle"
            className="fill-fg-secondary font-sans"
          >
            Grade {score.grade}
          </text>
        </svg>
        <div className="text-meta text-fg-secondary" data-testid="compliance-score-agents">
          {scoredAgentsCaption(score.total_active_agents, score.window_days)}
        </div>
      </div>

      <ul className="space-y-1.5" aria-label="Score by category">
        {score.categories.map((c) => {
          const intent = categoryIntent(c.status, c.coverage_pct)
          return (
            <li
              key={c.id}
              data-testid={`compliance-score-category-${c.id}`}
              data-intent={intent}
              onMouseEnter={() => onCategoryHover?.(c.id)}
              onMouseLeave={() => onCategoryHover?.(null)}
              className="relative cursor-default py-1.5 pl-3 pr-2"
              style={{ borderLeft: `2px solid ${statusVar(intent)}` }}
            >
              <div className="flex items-baseline justify-between gap-3">
                <span className="truncate text-body text-foreground">{c.label}</span>
                <span className="shrink-0 text-meta tabular-nums text-fg-secondary">
                  <span className="sr-only">{COMPLIANCE_LABEL[intent]}, </span>
                  {c.score.toFixed(1)}/{c.max_score}
                </span>
              </div>
              <div className="mt-1 h-[3px] overflow-hidden bg-muted">
                <div
                  className="h-full"
                  style={{
                    width: `${Math.max(0, Math.min(100, c.coverage_pct))}%`,
                    backgroundColor: statusVar(intent),
                    transition: "width 420ms ease-out",
                  }}
                />
              </div>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

/**
 * The score covers agents *active in the window*, not every registered
 * agent — say so, so it never reads as contradicting the tenant total.
 */
export function scoredAgentsCaption(activeAgents: number, windowDays: number): string {
  const agents = `${activeAgents} agent${activeAgents === 1 ? "" : "s"}`
  const window = windowDays === 1 ? "the last day" : `the last ${windowDays} days`
  return `Scored on ${agents} active in ${window}`
}
