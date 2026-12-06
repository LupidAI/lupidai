"use client"

/**
 * Framework matrix — per-framework compliance cards (ring + "N/M controls
 * met"), each expandable into its control list. Every card carries
 * `id="framework-{framework_id}"` so the crosswalk chart can scroll to it.
 *
 * Colours use the shared Met / Partial / Not met scale
 * (`compliance-status.ts`) — the same scale the crosswalk arcs use, so the
 * two views always agree.
 */

import { useState } from "react"
import { ChevronDown, ChevronUp, ListChecks } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { INTENT_STYLES } from "@/lib/status"
import { cn } from "@/lib/utils"
import type { FrameworkMapping, FrameworkMappingResponse } from "@/lib/types"

import {
  COMPLIANCE_LABEL,
  COMPLIANCE_SCALE,
  MET_THRESHOLD,
  controlIntent,
  pctIntent,
  statusVar,
} from "./compliance-status"

const VISIBLE_BY_DEFAULT = 6

const VALIDATION_LABEL: Record<string, string> = {
  direct: "Measured directly",
  indirect: "Inferred",
  not_assessable: "Not measurable",
}

export function ComplianceScaleLegend({ className }: { className?: string }) {
  return (
    <div
      className={cn("flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-fg-secondary", className)}
      data-testid="compliance-scale-legend"
    >
      {COMPLIANCE_SCALE.map((s) => (
        <span key={s.intent} className="inline-flex items-center gap-1">
          <span aria-hidden className={cn("size-2 rounded-full", INTENT_STYLES[s.intent].dot)} />
          {s.label}
          {s.range && <span className="text-fg-tertiary">({s.range})</span>}
        </span>
      ))}
    </div>
  )
}

function FrameworkRing({ pct }: { pct: number }) {
  const intent = pctIntent(pct)
  const radius = 20
  const circumference = 2 * Math.PI * radius
  const offset = circumference - (Math.max(0, Math.min(100, pct)) / 100) * circumference
  return (
    <div className="relative shrink-0">
      <svg width="48" height="48" viewBox="0 0 48 48" className="-rotate-90" aria-hidden>
        <circle cx="24" cy="24" r={radius} fill="none" className="stroke-muted" strokeWidth="4" />
        <circle
          cx="24"
          cy="24"
          r={radius}
          fill="none"
          strokeWidth="4"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ stroke: statusVar(intent), transition: "stroke-dashoffset 0.5s ease" }}
        />
      </svg>
      <span
        className={cn(
          "absolute inset-0 flex items-center justify-center text-meta font-semibold tabular-nums",
          INTENT_STYLES[intent].fg,
        )}
      >
        {Math.round(pct)}%
      </span>
    </div>
  )
}

function FrameworkCard({
  fw,
  isOpen,
  onToggle,
}: {
  fw: FrameworkMapping
  isOpen: boolean
  onToggle: () => void
}) {
  const assessable = fw.controls.filter((c) => c.validation_level !== "not_assessable")
  const controlsMet = assessable.filter((c) => c.status === "pass").length
  const notAssessable = fw.controls.length - assessable.length
  const intent = pctIntent(fw.compliance_pct)

  return (
    <div
      id={`framework-${fw.framework_id}`}
      data-testid={`compliance-framework-${fw.framework_id}`}
      data-intent={intent}
      className={cn(
        "rounded-lg border border-border bg-card transition-colors",
        isOpen ? "shadow-sm" : "hover:bg-surface-2",
      )}
    >
      <button
        type="button"
        className="flex w-full items-center gap-3 px-4 py-3 text-left"
        onClick={onToggle}
        aria-expanded={isOpen}
      >
        <FrameworkRing pct={fw.compliance_pct} />
        <div className="min-w-0 flex-1">
          <div className="line-clamp-2 text-body font-medium text-foreground" title={fw.framework_name}>{fw.framework_name}</div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-meta text-fg-secondary">
            <span>
              {controlsMet}/{assessable.length} controls met
            </span>
            {notAssessable > 0 && <span className="text-fg-tertiary">· {notAssessable} not measurable</span>}
          </div>
        </div>
        <StatusBadge intent={intent} label={COMPLIANCE_LABEL[intent]} variant="dot" />
        <ChevronDown
          aria-hidden
          className={cn("size-4 shrink-0 text-fg-tertiary transition-transform", isOpen && "rotate-180")}
        />
      </button>
      {isOpen && (
        <ul className="space-y-2.5 border-t border-border px-4 pb-3 pt-2.5">
          {fw.controls.map((ctrl) => {
            const ci = controlIntent(ctrl.status)
            return (
              <li key={ctrl.control_id} className="flex items-start gap-2 text-meta">
                <span aria-hidden className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", INTENT_STYLES[ci].dot)} />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-body font-medium text-foreground">{ctrl.control_name}</span>
                    <span className={cn("font-medium", INTENT_STYLES[ci].fg)}>{COMPLIANCE_LABEL[ci]}</span>
                  </div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-2 text-fg-tertiary">
                    <span className="font-mono">{ctrl.control_id}</span>
                    <span>· {VALIDATION_LABEL[ctrl.validation_level] ?? "Not measurable"}</span>
                  </div>
                  {ctrl.platform_evidence && (
                    <p className="mt-0.5 leading-relaxed text-fg-secondary">{ctrl.platform_evidence}</p>
                  )}
                </div>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

export function FrameworkMatrix({
  data,
  loading = false,
}: {
  data: FrameworkMappingResponse | undefined
  loading?: boolean
}) {
  const [expanded, setExpanded] = useState(false)
  const [expandedFw, setExpandedFw] = useState<string | null>(null)

  const frameworks = data?.frameworks ?? []
  const display = expanded ? frameworks : frameworks.slice(0, VISIBLE_BY_DEFAULT)
  const passing = frameworks.filter((fw) => fw.compliance_pct >= MET_THRESHOLD).length
  const avg = Math.round(
    frameworks.reduce((sum, fw) => sum + fw.compliance_pct, 0) / Math.max(frameworks.length, 1),
  )

  return (
    <SectionCard
      title="Framework coverage"
      icon={ListChecks}
      testId="compliance-framework-matrix"
      description="How your live evidence maps onto each framework's controls. Open a framework to see every control."
      meta={
        frameworks.length > 0 ? (
          <>
            <StatusBadge
              intent={passing === frameworks.length ? "ok" : "neutral"}
              label={`${passing}/${frameworks.length} met`}
              variant="dot"
            />
            <span className="tabular-nums">{avg}% average</span>
          </>
        ) : undefined
      }
      actions={<ComplianceScaleLegend className="hidden lg:flex" />}
    >
      {loading ? (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: VISIBLE_BY_DEFAULT }).map((_, i) => (
            <Skeleton key={i} className="h-[74px] w-full rounded-lg" />
          ))}
        </div>
      ) : frameworks.length === 0 ? (
        <p className="text-body text-fg-secondary">No framework mappings for this window yet.</p>
      ) : (
        <>
          <ComplianceScaleLegend className="mb-3 lg:hidden" />
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {display.map((fw) => (
              <FrameworkCard
                key={fw.framework_id}
                fw={fw}
                isOpen={expandedFw === fw.framework_id}
                onToggle={() => setExpandedFw(expandedFw === fw.framework_id ? null : fw.framework_id)}
              />
            ))}
          </div>
          {frameworks.length > VISIBLE_BY_DEFAULT && (
            <Button variant="ghost" size="sm" className="mt-3 w-full" onClick={() => setExpanded(!expanded)}>
              {expanded ? (
                <>
                  <ChevronUp className="mr-1 size-3.5" /> Show fewer
                </>
              ) : (
                <>
                  <ChevronDown className="mr-1 size-3.5" /> Show all {frameworks.length} frameworks
                </>
              )}
            </Button>
          )}
        </>
      )}
    </SectionCard>
  )
}
