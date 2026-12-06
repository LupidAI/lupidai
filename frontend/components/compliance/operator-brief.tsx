"use client"

/**
 * Operator Brief — a 1–2 sentence synthesis of the live governance
 * state, used as the PageHeader description (so it renders inline
 * phrasing content: a <span>, never a <p>). Mirrors `buildSectionLead()` on
 * /agents/groups: turns raw numbers into a sentence an operator
 * skim-reads in 2 seconds.
 *
 * The "below threshold" sentence is built from `topGapCategories()`, the
 * same list the Top gaps card renders (W6P-T3: one gap count).
 */

import type { EvidenceRiverResponse, FrameworkMappingResponse, GovernanceScore } from "@/lib/types"

import { gapSummarySentence, topGapCategories } from "./top-gaps"

interface OperatorBriefProps {
  score: GovernanceScore | undefined
  mapping: FrameworkMappingResponse | undefined
  river: EvidenceRiverResponse | undefined
}

export function OperatorBrief({ score, mapping, river }: OperatorBriefProps) {
  if (!score) {
    return (
      <span data-testid="compliance-operator-brief">
        Live evidence is loading.
      </span>
    )
  }

  if (score.total_active_agents === 0) {
    return (
      <span data-testid="compliance-operator-brief">
        No active agents in this tenant yet. Register an agent and apply a
        policy to start accumulating evidence here.
      </span>
    )
  }

  // Sentence 1: composite score + grade + window.
  const lead = `Governance score ${score.score}/100 (grade ${score.grade}) over the last ${score.window_days} days.`

  // Sentence 2: which categories pull the score down — the same list (and
  // count) the Top gaps card shows, so the header never disagrees with it.
  const categoryClause = gapSummarySentence(topGapCategories(score))

  // Sentence 3 (optional): framework readouts that are failing.
  const failingFrameworks =
    mapping?.frameworks?.filter(f => f.compliance_pct < 50) ?? []
  const frameworkClause = failingFrameworks.length
    ? `${failingFrameworks.length} framework${failingFrameworks.length === 1 ? "" : "s"} not met (${failingFrameworks
        .map(f => f.framework_name)
        .slice(0, 3)
        .join(", ")}${failingFrameworks.length > 3 ? "…" : ""}).`
    : null

  // Sentence 4 (optional): recent drift events.
  const driftCount = river?.drift_events?.length ?? 0
  const driftClause =
    driftCount > 0 ? `${driftCount} sudden change${driftCount === 1 ? "" : "s"} in evidence volume.` : null

  return (
    <span data-testid="compliance-operator-brief">
      <span className="text-foreground">{lead}</span>{" "}
      {categoryClause}
      {frameworkClause ? <> {frameworkClause}</> : null}
      {driftClause ? <> {driftClause}</> : null}
    </span>
  )
}
