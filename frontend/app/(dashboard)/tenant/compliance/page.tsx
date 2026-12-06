"use client"

/**
 * /tenant/compliance — the compliance dashboard (UX-59, W6-T4).
 *
 *   PageHeader  Compliance · live one-line brief · [Last 30 days ▾] [↻] [Breach investigation]
 *   Row 1       Governance score (gauge + categories) | Top gaps + Compliance profile (read-only)
 *   Row 2       Framework coverage (the matrix)
 *   Row 3       Explore crosswalk (collapsible chord chart, same colour scale as the matrix;
 *               side panel: the hovered / selected category's details, or the legend)
 *   Row 4       Evidence over time
 *   Row 5       Reports & evidence (the one report flow)
 *
 * The compliance profile is changed in Settings → Compliance profile
 * (/tenant/settings/compliance); this page shows it read-only with a link.
 */

import { useState } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { Bot, FileSearch, Gauge, Loader2, Network, RefreshCw, Waves, X } from "lucide-react"

import { useAuth } from "@/hooks/use-auth"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { INTENT_STYLES } from "@/lib/status"
import { cn } from "@/lib/utils"
import type { FrameworkMappingResponse, GovernanceScore, TenantSettingsRecord } from "@/lib/types"

import { ComplianceProfileSummary } from "@/components/compliance/compliance-profile-summary"
import { COMPLIANCE_LABEL, categoryIntent } from "@/components/compliance/compliance-status"
import {
  ControlCrosswalkConstellation,
  CrosswalkLegend,
  frameworkAbbreviation,
} from "@/components/compliance/control-crosswalk-constellation"
import { EvidenceRiver } from "@/components/compliance/evidence-river"
import { FrameworkMatrix } from "@/components/compliance/framework-matrix"
import { OperatorBrief } from "@/components/compliance/operator-brief"
import { OptionSelect } from "@/components/compliance/option-select"
import { ReportsEvidenceCard, WINDOW_OPTIONS } from "@/components/compliance/reports-evidence-card"
import { ScoreGaugeVertical } from "@/components/compliance/score-gauge-vertical"
import { TopGaps, plainRecommendation } from "@/components/compliance/top-gaps"

export default function CompliancePage() {
  const { user } = useAuth()
  const tenantId = user?.tenant_id
  const [windowDays, setWindowDays] = useState("30")
  const days = parseInt(windowDays, 10)
  // Shared hover between the score list, the crosswalk and its readout.
  const [hoveredCategory, setHoveredCategory] = useState<string | null>(null)
  // A category clicked in the crosswalk stays shown in the side panel.
  const [selectedCategory, setSelectedCategory] = useState<string | null>(null)
  const shownCategory = hoveredCategory ?? selectedCategory

  const governanceQuery = useQuery({
    queryKey: ["governance-score", days],
    queryFn: () => api.tenant.compliance.governanceScore(days),
    staleTime: 60_000,
  })

  const frameworkQuery = useQuery({
    queryKey: ["framework-mapping", days],
    queryFn: () => api.tenant.compliance.frameworkMapping(days),
    staleTime: 60_000,
  })

  // Per-agent gaps — used to deep-link each top gap to an agent missing it.
  const agentGapsQuery = useQuery({
    queryKey: ["compliance-agent-gaps", days],
    queryFn: () => api.tenant.compliance.agentGaps(days),
    staleTime: 60_000,
    retry: false,
  })

  // Evidence over time: each refresh fans out ~30–180 count queries
  // depending on the window, so poll gently.
  const riverQuery = useQuery({
    queryKey: ["compliance-evidence-river", days],
    queryFn: () => api.tenant.compliance.evidenceRiver(days),
    staleTime: 30_000,
    refetchInterval: 60_000,
  })

  const settingsQuery = useQuery({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId!),
    enabled: Boolean(tenantId),
    staleTime: 60_000,
  })

  const score = governanceQuery.data
  const mapping = frameworkQuery.data
  const river = riverQuery.data
  const isEmptyState = score !== undefined && score.total_active_agents === 0
  const isAnyLoading = governanceQuery.isLoading || frameworkQuery.isLoading
  const isRefreshing = governanceQuery.isFetching || frameworkQuery.isFetching || riverQuery.isFetching

  const refreshAll = () => {
    void governanceQuery.refetch()
    void frameworkQuery.refetch()
    void riverQuery.refetch()
    void agentGapsQuery.refetch()
  }

  // A crosswalk arc click scrolls its framework card into view and flashes it.
  const scrollToFramework = (frameworkId: string) => {
    const el = document.getElementById(`framework-${frameworkId}`)
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" })
      el.classList.add("ring-2", "ring-ring")
      setTimeout(() => el.classList.remove("ring-2", "ring-ring"), 1500)
    }
  }

  return (
    <div className="space-y-6" data-testid="compliance-page">
      <PageHeader
        icon={ENTITY_ICONS.compliance}
        title="Compliance"
        description={<OperatorBrief score={score} mapping={mapping} river={river} />}
        testId="compliance-page-header"
        secondaryActions={
          <>
            <OptionSelect
              value={windowDays}
              options={WINDOW_OPTIONS}
              onChange={setWindowDays}
              ariaLabel="Time window"
              className="w-36"
              testId="compliance-window"
            />
            <Button
              variant="ghost"
              size="icon"
              onClick={refreshAll}
              disabled={isAnyLoading}
              aria-label="Refresh"
              title="Refresh"
              data-testid="compliance-refresh"
            >
              {isRefreshing ? <Loader2 className="animate-spin" /> : <RefreshCw />}
            </Button>
          </>
        }
        primaryAction={
          <Button
            variant="outline"
            nativeButton={false}
            render={<Link href="/tenant/compliance/breach-investigation" />}
            data-testid="compliance-breach-link"
          >
            <FileSearch />
            Breach investigation
          </Button>
        }
      />

      {governanceQuery.isError && (
        <ErrorState
          title="Couldn't load the governance score"
          description="The compliance service didn't answer. Your evidence is safe; try again in a moment."
          details={governanceQuery.error instanceof Error ? governanceQuery.error.message : undefined}
          onRetry={() => void governanceQuery.refetch()}
          testId="compliance-score-error"
        />
      )}

      {isEmptyState && (
        <EmptyState
          variant="page"
          icon={Bot}
          title="No agents to score yet"
          description="Compliance scoring starts once agents are registered and producing audit events. You'll then see your governance score, framework coverage, top gaps and exportable evidence here."
          primaryAction={{ label: "Go to agents", href: "/agents", icon: Bot, testId: "compliance-empty-agents" }}
          testId="compliance-empty"
        />
      )}

      {!isEmptyState && (
        <>
          <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <SectionCard
              title="Governance score"
              icon={Gauge}
              testId="compliance-score"
              description="Seven categories, scored on your live evidence."
              className="lg:col-span-4"
            >
              <ScoreGaugeVertical
                score={score}
                loading={governanceQuery.isLoading}
                onCategoryHover={setHoveredCategory}
              />
            </SectionCard>
            <div className="flex flex-col gap-6 lg:col-span-8">
              <TopGaps
                score={score}
                agents={agentGapsQuery.data?.agents}
                loading={governanceQuery.isLoading}
              />
              <ComplianceProfileSummary
                settings={settingsQuery.data as TenantSettingsRecord | undefined}
                loading={settingsQuery.isLoading}
                className="flex-1"
              />
            </div>
          </section>

          <FrameworkMatrix data={mapping} loading={frameworkQuery.isLoading} />

          <SectionCard
            title="Explore crosswalk"
            icon={Network}
            testId="compliance-crosswalk"
            description="How each governance category feeds every framework's controls. Click a framework to jump to it."
            collapsible
            defaultOpen={false}
          >
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-8">
                <ControlCrosswalkConstellation
                  score={score}
                  mapping={mapping}
                  loading={isAnyLoading}
                  onFrameworkSelect={scrollToFramework}
                  onCategoryHover={setHoveredCategory}
                  onCategorySelect={(id) => setSelectedCategory((cur) => (cur === id ? null : id))}
                  highlightCategoryId={shownCategory}
                  selectedCategoryId={selectedCategory}
                  showLegend={false}
                />
              </div>
              <div className="space-y-4 lg:col-span-4">
                <HoveredCategoryReadout
                  score={score}
                  mapping={mapping}
                  categoryId={shownCategory}
                  selectedId={selectedCategory}
                  onSelect={setSelectedCategory}
                />
                <CrosswalkLegend className="border-t border-border pt-4" />
              </div>
            </div>
          </SectionCard>

          <SectionCard
            title="Evidence over time"
            icon={Waves}
            testId="compliance-evidence-river"
            description="Audit evidence by stream across the window. Markers show sudden changes in volume."
          >
            <EvidenceRiver data={river} loading={riverQuery.isLoading} />
          </SectionCard>
        </>
      )}

      <ReportsEvidenceCard key={days} defaultWindowDays={days} />
    </div>
  )
}

// ── Category readout (crosswalk side panel) ──────────────────────────────────

/** Per framework, how many of its controls a category feeds. */
function frameworksFedBy(mapping: FrameworkMappingResponse | undefined, categoryId: string) {
  return (mapping?.frameworks ?? [])
    .map((f) => ({
      id: f.framework_id,
      name: frameworkAbbreviation(f.framework_name),
      fullName: f.framework_name,
      count: (f.controls ?? []).filter((c) => (c.mapped_categories ?? []).includes(categoryId)).length,
    }))
    .filter((f) => f.count > 0)
    .sort((a, b) => b.count - a.count)
}

function HoveredCategoryReadout({
  score,
  mapping,
  categoryId,
  selectedId,
  onSelect,
}: {
  score: GovernanceScore | undefined
  mapping: FrameworkMappingResponse | undefined
  categoryId: string | null
  selectedId: string | null
  onSelect: (id: string | null) => void
}) {
  const cat = categoryId ? score?.categories.find((c) => c.id === categoryId) : undefined

  // Nothing pointed at or selected: every category as a pick list, so the
  // panel is never just a hint line.
  if (!cat) {
    const categories = score?.categories ?? []
    return (
      <div className="space-y-2" data-testid="compliance-category-readout">
        <p className="text-meta text-fg-secondary">
          Point at or select a category to see its coverage, what to improve and the controls it satisfies.
        </p>
        {categories.length > 0 && (
          <ul className="space-y-0.5" aria-label="Governance categories" data-testid="compliance-category-picker">
            {categories.map((c) => {
              const intent = categoryIntent(c.status, c.coverage_pct)
              return (
                <li key={c.id}>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onSelect(c.id)}
                    data-testid={`compliance-category-pick-${c.id}`}
                    className="w-full justify-between gap-3 px-2 text-left text-body font-normal text-foreground"
                  >
                    <span className="inline-flex min-w-0 items-center gap-2">
                      <span aria-hidden className={cn("size-1.5 shrink-0 rounded-full", INTENT_STYLES[intent].dot)} />
                      <span className="truncate">{c.label}</span>
                    </span>
                    <span className="shrink-0 text-meta tabular-nums text-fg-secondary">
                      <span className="sr-only">{COMPLIANCE_LABEL[intent]}, </span>
                      {c.coverage_pct.toFixed(0)}%
                    </span>
                  </Button>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    )
  }

  const intent = categoryIntent(cat.status, cat.coverage_pct)
  const controlIds = cat.satisfied_control_ids ?? []
  const fed = frameworksFedBy(mapping, cat.id)
  const isSelected = selectedId === cat.id
  return (
    <div className="space-y-2 text-meta" data-testid="compliance-category-readout">
      <div className="flex items-start justify-between gap-2">
        <div className="text-subhead font-semibold text-foreground">{cat.label}</div>
        {isSelected && (
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={() => onSelect(null)}
            aria-label="Clear selection"
            title="Clear selection"
            data-testid="compliance-category-clear"
          >
            <X />
          </Button>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2 text-fg-secondary">
        <span className={cn("inline-flex items-center gap-1 font-medium", INTENT_STYLES[intent].fg)}>
          <span aria-hidden className={cn("size-1.5 rounded-full", INTENT_STYLES[intent].dot)} />
          {COMPLIANCE_LABEL[intent]}
        </span>
        <span className="tabular-nums">
          {cat.coverage_pct.toFixed(0)}% covered · {cat.score.toFixed(1)}/{cat.max_score} points
        </span>
      </div>
      {cat.recommendations.length > 0 && (
        <ul className="list-disc space-y-1 pl-4 text-fg-secondary">
          {cat.recommendations.slice(0, 3).map((r, i) => (
            <li key={i}>{plainRecommendation(r)}</li>
          ))}
        </ul>
      )}
      {fed.length > 0 && (
        <div className="space-y-1 border-t border-border pt-2" data-testid="compliance-category-frameworks">
          <div className="text-fg-secondary">
            Feeds {fed.length} framework{fed.length === 1 ? "" : "s"}
          </div>
          <ul className="space-y-0.5">
            {fed.map((f) => (
              <li key={f.id} className="flex items-baseline justify-between gap-3 text-foreground">
                <span className="truncate" title={f.fullName}>
                  {f.name}
                </span>
                <span className="shrink-0 tabular-nums text-fg-secondary">
                  {f.count} control{f.count === 1 ? "" : "s"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {controlIds.length > 0 && (
        <div className="space-y-1 border-t border-border pt-2">
          <div className="text-fg-secondary">
            Satisfies {controlIds.length} control{controlIds.length === 1 ? "" : "s"}
          </div>
          <div className="flex flex-wrap gap-1">
            {controlIds.slice(0, 8).map((id) => (
              <span key={id} className="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-fg-secondary">
                {id}
              </span>
            ))}
            {controlIds.length > 8 && <span className="text-fg-tertiary">+{controlIds.length - 8} more</span>}
          </div>
        </div>
      )}
    </div>
  )
}
