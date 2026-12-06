"use client"

/**
 * Reports & evidence — the one report flow on the compliance dashboard
 * (UX-59: replaces three overlapping generators — the scoped governance
 * report, the SOC 2 / PCI-DSS / HIPAA cards and the audit-evidence export).
 *
 *   Report on  → All governance | SOC 2 Type II | PCI-DSS | HIPAA
 *   Scope      → All agents | A group | One agent   (All governance only)
 *   Window     → Last 7 / 14 / 30 / 90 days
 *   Format     → PDF summary | CSV evidence
 *
 * "PDF summary" fetches the report, previews it here and prints it through
 * the browser ("Save as PDF"); the raw JSON stays one click away.
 * "CSV evidence" previews the audit-evidence slice and downloads it as CSV
 * through the BFF (`reportBlob`, so the operator header is injected).
 */

import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Braces, FileDown, FileText, Loader2, Play, Printer } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { ErrorState } from "@/components/error-state"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { StatTile } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import { humanizeEventType } from "@/lib/humanize"
import type { ComplianceReport } from "@/lib/types"

import { COMPLIANCE_LABEL, controlIntent, pctIntent } from "./compliance-status"
import { OptionSelect, type Option } from "./option-select"
import { downloadBlob, downloadJson, printDocument, type PrintDocument } from "./print-report"

export type ReportSource = "governance" | "soc2" | "pci-dss" | "hipaa"
export type ReportScope = "all" | "group" | "agent"
export type ReportFormat = "pdf" | "csv"
export type EvidenceType = "full" | "access" | "lifecycle" | "pii"

export const SOURCE_OPTIONS: readonly Option<ReportSource>[] = [
  { value: "governance", label: "All governance" },
  { value: "soc2", label: "SOC 2 Type II" },
  { value: "pci-dss", label: "PCI-DSS" },
  { value: "hipaa", label: "HIPAA" },
]

const SCOPE_OPTIONS: readonly Option<ReportScope>[] = [
  { value: "all", label: "All agents" },
  { value: "group", label: "A group" },
  { value: "agent", label: "One agent" },
]

export const WINDOW_OPTIONS: readonly Option<string>[] = [
  { value: "7", label: "Last 7 days" },
  { value: "14", label: "Last 14 days" },
  { value: "30", label: "Last 30 days" },
  { value: "90", label: "Last 90 days" },
]

const FORMAT_OPTIONS: readonly Option<ReportFormat>[] = [
  { value: "pdf", label: "PDF summary" },
  { value: "csv", label: "CSV evidence" },
]

const EVIDENCE_OPTIONS: readonly Option<EvidenceType>[] = [
  { value: "full", label: "All audit events" },
  { value: "access", label: "Access decisions (allowed / blocked)" },
  { value: "lifecycle", label: "Lifecycle changes" },
  { value: "pii", label: "Personal data redaction" },
]

/**
 * Framework reports use the server's default window (the client sends none),
 * which is each framework's standard lookback: 365 days for SOC 2 and PCI-DSS,
 * 2190 days (six years, the HIPAA documentation-retention period) for HIPAA.
 * Mirrors `resolve_window_days(&q, …)` in `crates/agentum-api/src/routes/compliance.rs`.
 * The result itself states the exact period from the response.
 */
export const FRAMEWORK_WINDOW_LABEL: Record<Exclude<ReportSource, "governance">, string> = {
  soc2: "Last 12 months",
  "pci-dss": "Last 12 months",
  hipaa: "Last 6 years",
}

interface LegacyReport {
  generated_at?: string
  period_start?: string
  period_end?: string
  window_days?: number
  sections?: { control_id: string; control_name: string; status: string; evidence?: string[]; findings?: string[] }[]
  summary?: { total_controls: number; passed: number; failed: number; needs_review?: number; not_applicable?: number }
}

interface EvidenceReport {
  summary?: { event_type: string; count: number; avg_risk_score: number }[]
  high_risk_events?: { event_id: string; event_type: string; ts: string; outcome: string; risk_score: number }[]
}

type Request =
  | { kind: "governance"; windowDays: number; scope: ReportScope; scopeId: string }
  | { kind: "framework"; id: Exclude<ReportSource, "governance"> }
  | { kind: "csv"; type: EvidenceType; windowDays: number }

function sinceIso(windowDays: number): string {
  return new Date(Date.now() - windowDays * 86_400_000).toISOString()
}

/** "20 Nov 2020 – 19 Nov 2026" from the report's period, or null when the server didn't send one. */
function reportPeriod(report: LegacyReport): string | null {
  if (!report.period_start || !report.period_end) return null
  const start = new Date(report.period_start)
  const end = new Date(report.period_end)
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return null
  const fmt = (d: Date) => d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })
  return `${fmt(start)} – ${fmt(end)}`
}

function sourceLabel(id: ReportSource): string {
  return SOURCE_OPTIONS.find((o) => o.value === id)?.label ?? id
}

export function ReportsEvidenceCard({ defaultWindowDays = 30 }: { defaultWindowDays?: number }) {
  const [source, setSource] = useState<ReportSource>("governance")
  const [scope, setScope] = useState<ReportScope>("all")
  const [scopeId, setScopeId] = useState("")
  const [windowDays, setWindowDays] = useState(String(defaultWindowDays))
  const [format, setFormat] = useState<ReportFormat>("pdf")
  const [evidenceType, setEvidenceType] = useState<EvidenceType>("full")
  const [request, setRequest] = useState<Request | null>(null)
  const [downloadError, setDownloadError] = useState<string | null>(null)

  const days = parseInt(windowDays, 10) || defaultWindowDays
  const isFramework = format === "pdf" && source !== "governance"
  const scopeApplies = format === "pdf" && source === "governance"
  const needsScopeId = scopeApplies && scope !== "all"
  const canGenerate = !needsScopeId || scopeId.trim().length > 0

  const query = useQuery({
    queryKey:
      request === null
        ? ["compliance-report-flow", "idle"]
        : request.kind === "governance"
          ? ["governance-report", request.windowDays, request.scope, request.scopeId]
          : request.kind === "framework"
            ? ["compliance", request.id]
            : ["compliance-report", request.type, request.windowDays],
    queryFn: async (): Promise<unknown> => {
      if (!request) return null
      if (request.kind === "governance") {
        return api.tenant.compliance.governanceReport({
          windowDays: request.windowDays,
          scope: request.scope,
          scopeId: request.scopeId || undefined,
        })
      }
      if (request.kind === "framework") {
        return request.id === "soc2"
          ? api.tenant.compliance.soc2()
          : request.id === "pci-dss"
            ? api.tenant.compliance.pciDss()
            : api.tenant.compliance.hipaa()
      }
      return api.tenant.compliance.report({ type: request.type, format: "json", from: sinceIso(request.windowDays) })
    },
    enabled: request !== null,
    retry: false,
    staleTime: 60_000,
  })

  function generate() {
    setDownloadError(null)
    const next: Request =
      format === "csv"
        ? { kind: "csv", type: evidenceType, windowDays: days }
        : source === "governance"
          ? { kind: "governance", windowDays: days, scope, scopeId: scope === "all" ? "" : scopeId.trim() }
          : { kind: "framework", id: source }
    const same = request !== null && JSON.stringify(request) === JSON.stringify(next)
    setRequest(next)
    if (same) void query.refetch()
  }

  async function downloadCsv(type: EvidenceType, windowDaysForCsv: number) {
    setDownloadError(null)
    try {
      const blob = await api.tenant.compliance.reportBlob({ type, format: "csv", from: sinceIso(windowDaysForCsv) })
      downloadBlob(blob, `compliance_${type}_${new Date().toISOString().slice(0, 10)}.csv`)
    } catch (e) {
      setDownloadError(e instanceof Error ? e.message : "The download failed.")
    }
  }

  const fieldLabel = "text-meta font-medium text-fg-secondary"
  const hint = "text-meta text-fg-tertiary"

  return (
    <SectionCard
      title="Reports & evidence"
      icon={FileText}
      testId="compliance-reports"
      description="Build one report: pick what it covers, who, which window, and how you want it."
      contentClassName="space-y-5"
    >
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" data-testid="compliance-report-form">
        <div className="space-y-1.5">
          <div className={fieldLabel}>1. Report on</div>
          <OptionSelect
            value={source}
            options={SOURCE_OPTIONS}
            onChange={setSource}
            ariaLabel="Report on"
            disabled={format === "csv"}
            displayLabel={format === "csv" ? "Audit evidence" : undefined}
            className="w-full"
            testId="compliance-report-source"
          />
          {format === "csv" && <p className={hint}>CSV evidence is the raw audit trail behind every framework.</p>}
        </div>

        <div className="space-y-1.5">
          <div className={fieldLabel}>2. Scope</div>
          <OptionSelect
            value={scopeApplies ? scope : "all"}
            options={SCOPE_OPTIONS}
            onChange={setScope}
            ariaLabel="Scope"
            disabled={!scopeApplies}
            className="w-full"
            testId="compliance-report-scope"
          />
          {needsScopeId && (
            <Input
              value={scopeId}
              onChange={(e) => setScopeId(e.target.value)}
              placeholder={scope === "agent" ? "Agent ID" : "Group name"}
              aria-label={scope === "agent" ? "Agent ID" : "Group name"}
              className={scope === "agent" ? "font-mono" : undefined}
              data-testid="compliance-report-scope-id"
            />
          )}
          {!scopeApplies && <p className={hint}>Covers every agent in the tenant.</p>}
        </div>

        <div className="space-y-1.5">
          <div className={fieldLabel}>3. Window</div>
          <OptionSelect
            value={windowDays}
            options={WINDOW_OPTIONS}
            onChange={setWindowDays}
            ariaLabel="Report window"
            disabled={isFramework}
            displayLabel={source !== "governance" && isFramework ? FRAMEWORK_WINDOW_LABEL[source] : undefined}
            className="w-full"
            testId="compliance-report-window"
          />
          {isFramework && (
            <p className={hint} data-testid="compliance-report-window-hint">
              Framework reports use each framework&apos;s standard lookback.
            </p>
          )}
        </div>

        <div className="space-y-1.5">
          <div className={fieldLabel}>4. Format</div>
          <OptionSelect
            value={format}
            options={FORMAT_OPTIONS}
            onChange={setFormat}
            ariaLabel="Format"
            className="w-full"
            testId="compliance-report-format"
          />
          {format === "csv" && (
            <OptionSelect
              value={evidenceType}
              options={EVIDENCE_OPTIONS}
              onChange={setEvidenceType}
              ariaLabel="Evidence type"
              className="w-full"
              testId="compliance-report-evidence-type"
            />
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={generate} disabled={query.isFetching || !canGenerate} data-testid="compliance-report-generate">
          {query.isFetching ? <Loader2 className="animate-spin" /> : <Play />}
          {format === "csv" ? "Preview evidence" : "Generate summary"}
        </Button>
        {format === "csv" && (
          <Button
            variant="outline"
            onClick={() => void downloadCsv(evidenceType, days)}
            data-testid="compliance-report-download-csv"
          >
            <FileDown />
            Download CSV
          </Button>
        )}
      </div>

      {downloadError && (
        <p className="text-meta text-status-danger-fg" role="alert" data-testid="compliance-report-download-error">
          {downloadError}
        </p>
      )}

      {request && (
        <div data-testid="compliance-report-result" className="space-y-3 border-t border-border pt-4">
          {query.isFetching && !query.data ? (
            <div className="space-y-2">
              <Skeleton className="h-4 w-full" />
              <Skeleton className="h-4 w-2/3" />
              <Skeleton className="h-4 w-1/2" />
            </div>
          ) : query.isError ? (
            <ErrorState
              title="Couldn't build the report"
              description="The report service didn't answer. Try again in a moment."
              details={query.error instanceof Error ? query.error.message : undefined}
              onRetry={() => void query.refetch()}
            />
          ) : request.kind === "governance" ? (
            <GovernanceResult report={query.data as ComplianceReport | undefined} />
          ) : request.kind === "framework" ? (
            <FrameworkResult id={request.id} report={query.data as LegacyReport | undefined} />
          ) : (
            <EvidenceResult
              data={(query.data as { evidence?: unknown } | undefined)?.evidence as EvidenceReport | undefined}
            />
          )}
        </div>
      )}
    </SectionCard>
  )
}

// ── Results ────────────────────────────────────────────────────────────────

function ResultActions({ onPrint, onJson }: { onPrint: () => void; onJson: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button size="sm" variant="outline" onClick={onPrint} data-testid="compliance-report-download-pdf">
        <Printer />
        Download PDF
      </Button>
      <Button size="sm" variant="outline" onClick={onJson} data-testid="compliance-report-download-json">
        <Braces />
        Download JSON
      </Button>
    </div>
  )
}

export function governancePrintDoc(report: ComplianceReport): PrintDocument {
  const gs = report.governance_score
  return {
    title: "Governance compliance report",
    subtitle: `${report.scope_detail} · last ${report.window_days} days · generated ${new Date(report.generated_at).toLocaleString()}`,
    sections: [
      {
        heading: "Summary",
        facts: [
          { label: "Governance score", value: gs ? `${gs.score}/100 (grade ${gs.grade})` : "Not reported" },
          { label: "Agents", value: String(report.summary.total_agents) },
          { label: "Compliant agents", value: String(report.summary.agents_compliant) },
          { label: "Agents at risk", value: String(report.summary.agents_at_risk) },
          {
            label: "Frameworks met",
            value: `${report.summary.frameworks_passing}/${report.summary.frameworks_total}`,
          },
          { label: "Report ID", value: report.report_id },
        ],
      },
      { heading: "Top gaps", bullets: report.summary.top_gaps },
      {
        heading: "Governance categories",
        table: {
          columns: ["Category", "Points", "Coverage"],
          rows: (gs?.categories ?? []).map((c) => [c.label, `${c.score}/${c.max_score}`, `${Math.round(c.coverage_pct)}%`]),
        },
      },
      {
        heading: "Frameworks",
        table: {
          columns: ["Framework", "Compliance", "Status"],
          rows: (report.framework_mappings ?? []).map((f) => [
            f.framework_name,
            `${Math.round(f.compliance_pct)}%`,
            COMPLIANCE_LABEL[pctIntent(f.compliance_pct)],
          ]),
        },
      },
    ],
  }
}

function GovernanceResult({ report }: { report: ComplianceReport | undefined }) {
  if (!report?.summary) return <p className="text-body text-fg-secondary">The report came back empty.</p>
  const s = report.summary
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-meta text-fg-secondary">
          <span className="text-body font-medium text-foreground">Governance compliance report</span>
          <StatusBadge intent="neutral" label={report.scope_detail} icon={null} />
          <span>{new Date(report.generated_at).toLocaleString()}</span>
        </div>
        <ResultActions
          onPrint={() => printDocument(governancePrintDoc(report))}
          onJson={() => downloadJson(report, `${report.report_id}.json`)}
        />
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatTile label="Agents" value={s.total_agents} intent="neutral" testId="compliance-report-agents" />
        <StatTile
          label="Compliant"
          value={s.agents_compliant}
          intent={s.agents_compliant > 0 ? "ok" : "neutral"}
          testId="compliance-report-compliant"
        />
        <StatTile
          label="At risk"
          value={s.agents_at_risk}
          intent={s.agents_at_risk > 0 ? "danger" : "neutral"}
          testId="compliance-report-at-risk"
        />
        <StatTile
          label="Frameworks met"
          value={`${s.frameworks_passing}/${s.frameworks_total}`}
          intent="neutral"
          testId="compliance-report-frameworks"
        />
      </div>
      {s.top_gaps.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-meta font-medium text-fg-secondary">Top gaps in this report</div>
          <ul className="space-y-1">
            {s.top_gaps.map((gap, i) => (
              <li key={i} className="flex items-center gap-2 text-body">
                <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-status-danger-fg" />
                <span>{gap}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

function frameworkPrintDoc(id: Exclude<ReportSource, "governance">, report: LegacyReport): PrintDocument {
  const sections = report.sections ?? []
  const period = reportPeriod(report)
  const generated = report.generated_at ? new Date(report.generated_at).toLocaleString() : null
  const subtitle = period
    ? `Covers ${period}${generated ? ` · generated ${generated}` : ""}`
    : generated
      ? `Generated ${generated}`
      : undefined
  return {
    title: `${sourceLabel(id)} compliance report`,
    subtitle,
    sections: [
      {
        heading: "Summary",
        facts: report.summary
          ? [
              { label: "Controls", value: String(report.summary.total_controls) },
              { label: "Passed", value: String(report.summary.passed) },
              { label: "Failed", value: String(report.summary.failed) },
              { label: "Needs review", value: String(report.summary.needs_review ?? 0) },
              { label: "Not applicable", value: String(report.summary.not_applicable ?? 0) },
            ]
          : [],
      },
      {
        heading: "Controls",
        table: {
          columns: ["Control", "Name", "Status", "Findings"],
          rows: sections.map((c) => [
            c.control_id,
            c.control_name,
            COMPLIANCE_LABEL[controlIntent(c.status)],
            (c.findings ?? []).join("; "),
          ]),
        },
      },
    ],
  }
}

function FrameworkResult({ id, report }: { id: Exclude<ReportSource, "governance">; report: LegacyReport | undefined }) {
  if (!report) return <p className="text-body text-fg-secondary">The report came back empty.</p>
  const sections = report.sections ?? []
  const passCount = report.summary?.passed ?? sections.filter((c) => c.status === "pass").length
  const total = report.summary?.total_controls ?? sections.length
  const failCount = report.summary?.failed ?? sections.filter((c) => c.status === "fail").length
  if (total === 0) return <p className="text-body text-fg-secondary">No controls were evaluated.</p>
  const pct = Math.round((passCount / total) * 100)
  const intent = pctIntent(pct)
  const period = reportPeriod(report)
  return (
    <div className="space-y-3" data-testid={`compliance-report-framework-${id}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-meta text-fg-secondary">
          <span className="text-body font-medium text-foreground">{sourceLabel(id)}</span>
          <StatusBadge intent={intent} label={COMPLIANCE_LABEL[intent]} />
          <span className="tabular-nums">
            {passCount}/{total} controls passed
          </span>
          {failCount > 0 && <span className="tabular-nums text-status-danger-fg">{failCount} failed</span>}
          {period && (
            <span className="tabular-nums" data-testid="compliance-report-period">
              Covers {period}
            </span>
          )}
          {report.generated_at && <span>Generated {new Date(report.generated_at).toLocaleDateString()}</span>}
        </div>
        <ResultActions
          onPrint={() => printDocument(frameworkPrintDoc(id, report))}
          onJson={() => downloadJson(report, `${id}_compliance_report.json`)}
        />
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-muted" aria-hidden>
        <div
          className="h-full rounded-full"
          style={{ width: `${pct}%`, backgroundColor: `var(--status-${intent}-fg)`, transition: "width 0.5s ease" }}
        />
      </div>
    </div>
  )
}

function EvidenceResult({ data }: { data: EvidenceReport | undefined }) {
  const summary = data?.summary ?? []
  const risky = data?.high_risk_events ?? []
  if (summary.length === 0 && risky.length === 0) {
    return <p className="text-body text-fg-secondary">No audit events in this window.</p>
  }
  return (
    <div className="space-y-4">
      {summary.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-meta font-medium text-fg-secondary">Events by type</div>
          <ul className="divide-y divide-border rounded-md border border-border">
            {summary.map((row) => (
              <li key={row.event_type} className="flex items-center justify-between gap-4 px-3 py-1.5 text-meta">
                <span className="text-foreground">{humanizeEventType(row.event_type)}</span>
                <span className="flex items-center gap-4 tabular-nums text-fg-secondary">
                  <span>{row.count} events</span>
                  <span className={row.avg_risk_score > 0.5 ? "text-status-danger-fg" : undefined}>
                    average risk {(row.avg_risk_score * 100).toFixed(0)}%
                  </span>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {risky.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-meta font-medium text-status-danger-fg">High-risk events ({risky.length})</div>
          <ul className="max-h-48 divide-y divide-border overflow-y-auto rounded-md border border-border">
            {risky.map((e) => (
              <li key={e.event_id} className="flex items-center justify-between gap-4 px-3 py-1.5 text-meta">
                <span className="text-foreground">{humanizeEventType(e.event_type)}</span>
                <span className="flex items-center gap-2 text-fg-secondary">
                  <span className="font-mono">{new Date(e.ts).toLocaleString()}</span>
                  <StatusBadge intent="danger" label={`Risk ${(e.risk_score * 100).toFixed(0)}%`} />
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
