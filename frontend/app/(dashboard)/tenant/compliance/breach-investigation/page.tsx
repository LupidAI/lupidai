"use client"
/**
 * Breach investigation dashboard.
 *
 * Admin-only blast-radius report: operator enters compromised principals
 * and a time window, server returns aggregates + timeline + regulatory
 * deadline countdowns derived from the tenant's compliance profile.
 *
 * Notable behaviors:
 * * Time window defaults to the last 7 days (server's fallback), so
 *   hitting "Run" with an empty window still produces a useful report.
 * * Regulatory deadlines are rendered as a table so analysts can scan
 *   multiple deadlines at a glance without clicking into cards.
 */

import { useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { Skeleton } from "@/components/ui/skeleton"
import { PermissionGate } from "@/components/permission-gate"
import { ErrorState } from "@/components/error-state"
import { Chip } from "@/components/chip"
import { api } from "@/lib/api"
import { useAuth } from "@/hooks/use-auth"
import { fmtDateTime } from "@/lib/format"
import { isDenyOutcome } from "@/lib/audit-outcome"
import type {
  BreachReport,
  BreachRegulatoryDeadline,
  BreachTimelineEntry,
} from "@/lib/types"
import {
  AlertTriangle,
  Clock,
  FileSearch,
  MapPin,
  Play,
  Microscope,
  Users,
} from "lucide-react"

const FRAMEWORK_LABELS: Record<BreachRegulatoryDeadline["framework"], string> = {
  hipaa: "HIPAA",
  gdpr: "GDPR",
  pci_dss: "PCI-DSS",
  fedramp: "FedRAMP",
}

/** Urgency tint for a deadline card — red under 24h, yellow under a week. */
function urgencyClass(d: BreachRegulatoryDeadline): string {
  if (d.hours_remaining == null) return "text-muted-foreground"
  if (d.hours_remaining < 24) return "text-rose-700 dark:text-rose-400"
  if (d.hours_remaining < 24 * 7) return "text-amber-700 dark:text-amber-400"
  return "text-foreground"
}

/** Default window: last 7 days, rendered as datetime-local strings. */
function defaultTimeWindow(): { from: string; to: string } {
  const now = new Date()
  const from = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)
  const toIso = now.toISOString().slice(0, 16)
  const fromIso = from.toISOString().slice(0, 16)
  return { from: fromIso, to: toIso }
}

function datetimeLocalToRfc3339(s: string): string | undefined {
  if (!s) return undefined
  const d = new Date(s)
  if (isNaN(d.getTime())) return undefined
  return d.toISOString()
}

export default function BreachInvestigationPage() {
  const { user, isLoading: authLoading } = useAuth()
  const initialWindow = defaultTimeWindow()

  const [principalsRaw, setPrincipalsRaw] = useState<string>("")
  const [fromLocal, setFromLocal] = useState<string>(initialWindow.from)
  const [toLocal, setToLocal] = useState<string>(initialWindow.to)
  const [resourcePatternsRaw, setResourcePatternsRaw] = useState<string>("")
  const [report, setReport] = useState<BreachReport | null>(null)

  const runMutation = useMutation({
    mutationFn: async () => {
      const compromised_principals = principalsRaw
        .split(/[\n,]/)
        .map(s => s.trim())
        .filter(Boolean)
      if (compromised_principals.length === 0) {
        throw new Error("Add at least one compromised principal (agent:<id>, user:<email>, or api_key:<id>).")
      }
      const affected_resource_patterns = resourcePatternsRaw
        .split(/[\n,]/)
        .map(s => s.trim())
        .filter(Boolean)
      const body = {
        compromised_principals,
        time_window: {
          from: datetimeLocalToRfc3339(fromLocal),
          to: datetimeLocalToRfc3339(toLocal),
        },
        affected_resource_patterns,
      }
      return api.breachInvestigation.run(body)
    },
    onSuccess: (r) => {
      setReport(r)
      toast.success(
        `Investigation complete — ${r.actions_during_window.toLocaleString()} actions in window, ${r.policy_denials_during_window} denials`,
      )
    },
    onError: (e: Error) => {
      toast.error(e.message)
    },
  })

  if (authLoading) return <Skeleton className="h-40 w-full" />
  if (!user) return null

  return (
    <PermissionGate minRole="admin">
      <div className="space-y-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
              {/* Microscope describes the operator's verb (forensic
                  examination), not the threat archetype (the breach itself).
                  Drops the permanent red — color-as-status on a static
                  heading is alarm fatigue; reserve red for live data. */}
              <Microscope className="h-5 w-5 text-muted-foreground" />
              Breach investigation
            </h1>
            <p className="text-muted-foreground text-sm mt-1">
              Blast-radius report for a set of compromised principals across a time window.
              Surfaces affected data subjects, unique IP sources, and regulatory-notification deadlines.
            </p>
          </div>
        </div>

        <section className="border border-border bg-card">
          <header className="px-4 py-2.5 border-b border-border">
            <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
              investigation inputs
            </div>
            <p className="text-meta text-fg-secondary mt-0.5">
              Principals: one per line or comma-separated.  Prefix with the kind —
              {" "}<code className="font-mono">agent:&lt;id&gt;</code>,{" "}
              <code className="font-mono">user:&lt;email&gt;</code>, or{" "}
              <code className="font-mono">api_key:&lt;id&gt;</code>.
            </p>
          </header>
          <div className="px-4 py-4 space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="principals">Compromised principals</Label>
              <Textarea
                id="principals"
                rows={3}
                placeholder={"agent:11111111-2222-3333-4444-555555555555\nuser:alice@example.com\napi_key:ak_abc123"}
                value={principalsRaw}
                onChange={e => setPrincipalsRaw(e.target.value)}
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <Label htmlFor="from">Window start</Label>
                <Input
                  id="from"
                  type="datetime-local"
                  value={fromLocal}
                  onChange={e => setFromLocal(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="to">Window end</Label>
                <Input
                  id="to"
                  type="datetime-local"
                  value={toLocal}
                  onChange={e => setToLocal(e.target.value)}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="patterns">Affected resource patterns (optional)</Label>
              <Textarea
                id="patterns"
                rows={2}
                placeholder={"patient:*\nreports/q*"}
                value={resourcePatternsRaw}
                onChange={e => setResourcePatternsRaw(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                Filters the <em>affected_resources</em> list. Supports{" "}
                <code>prefix*</code> and exact matches. Leave empty to include all touched resources.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <Button
                onClick={() => runMutation.mutate()}
                disabled={runMutation.isPending || principalsRaw.trim() === ""}
              >
                <Play className="h-3.5 w-3.5 mr-1" />
                {runMutation.isPending ? "Running…" : "Run investigation"}
              </Button>
              {report && (
                <span className="text-xs text-muted-foreground">
                  Last run: {fmtDateTime(report.investigation_created_at)}
                </span>
              )}
            </div>

            {runMutation.isError && (
              <ErrorState
                title="Investigation failed"
                description={(runMutation.error as Error).message}
              />
            )}
          </div>
        </section>

        {report && <ReportView report={report} />}
      </div>
    </PermissionGate>
  )
}

function ReportView({ report }: { report: BreachReport }) {
  // Inline metric strip — replaces the 4-card grid that read as
  // generic SaaS chrome.  A breach report is "over a window: N actions,
  // M denials, K subjects exposed across J source IPs" — one bordered
  // surface, hairline columns, mono tabular numerals.  Operators read
  // it as a single sentence, not four separate cards.
  const denials = report.policy_denials_during_window
  const subjects = report.affected_data_subjects
  const metrics = [
    { eyebrow: "actions in window", value: report.actions_during_window.toLocaleString(), tone: "" },
    { eyebrow: "policy denials",     value: denials.toLocaleString(),  tone: denials > 0 ? "text-rose-700 dark:text-rose-400" : "" },
    { eyebrow: "affected subjects",  value: subjects.toLocaleString(), tone: subjects > 0 ? "text-amber-700 dark:text-amber-400" : "" },
    { eyebrow: "unique src ips",     value: report.unique_ip_sources.length.toLocaleString(), tone: "" },
  ] as const

  return (
    <div className="space-y-6">
      <div className="border border-border bg-card grid grid-cols-2 sm:grid-cols-4 divide-x divide-border/40" data-testid="breach-metric-strip">
        {metrics.map(m => (
          <div key={m.eyebrow} className="px-4 py-3">
            <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
              {m.eyebrow}
            </div>
            <div className={`mt-1 text-[22px] font-mono tabular-nums font-semibold ${m.tone || "text-foreground"}`}>
              {m.value}
            </div>
          </div>
        ))}
      </div>

      <RegulatoryDeadlinesCard deadlines={report.regulatory_deadlines} profile={report.effective_compliance_profile} />

      {report.affected_resources.length > 0 && (
        <AffectedResourcesCard resources={report.affected_resources} />
      )}

      {report.unique_ip_sources.length > 0 && (
        <UniqueIpsCard ips={report.unique_ip_sources} />
      )}

      <TimelineCard timeline={report.timeline} />
    </div>
  )
}


function RegulatoryDeadlinesCard({
  deadlines,
  profile,
}: {
  deadlines: BreachRegulatoryDeadline[]
  profile: string
}) {
  return (
    <section className="border border-border bg-card">
      <header className="px-4 py-2.5 border-b border-border flex items-baseline justify-between gap-3 flex-wrap">
        <div>
          <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            regulatory deadlines
          </div>
          <p className="text-meta text-fg-secondary mt-0.5">
            Notification windows derived from this tenant&apos;s compliance profile.
          </p>
        </div>
        <Chip tone="neutral">
          profile · {profile}
        </Chip>
      </header>
      <div className="px-4 py-3">
        {deadlines.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No regulatory notification deadline is attached to the tenant&apos;s current profile (<code>{profile}</code>).
            Activate a regulated profile (hipaa, gdpr, pci_dss, fedramp) in{" "}
            <a href="/tenant/settings" className="underline">Settings → Tenant</a> if this tenant processes regulated data.
          </p>
        ) : (
          <div className="divide-y">
            {deadlines.map((d) => (
              <div key={d.framework} className="py-3 first:pt-0 last:pb-0">
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2">
                    <Badge variant="secondary" className="text-xs">
                      {FRAMEWORK_LABELS[d.framework]}
                    </Badge>
                    <span className="text-sm font-medium">{d.notification_target}</span>
                  </div>
                  <div className={`text-sm font-mono tabular-nums ${urgencyClass(d)}`}>
                    {d.deadline ? (
                      d.days_remaining != null
                        ? `${d.days_remaining}d (${d.hours_remaining}h)`
                        : `${d.hours_remaining}h`
                    ) : (
                      "immediate"
                    )}
                  </div>
                </div>
                <p className="text-xs text-muted-foreground mt-1">{d.citation}</p>
                {d.deadline && (
                  <p className="text-xs text-muted-foreground">
                    Deadline: <span className="font-mono">{fmtDateTime(d.deadline)}</span>
                  </p>
                )}
                {d.notes && (
                  <p className="text-xs text-muted-foreground italic mt-1">{d.notes}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  )
}

function AffectedResourcesCard({ resources }: { resources: string[] }) {
  return (
    <section className="border border-border bg-card">
      <header className="px-4 py-2.5 border-b border-border flex items-baseline justify-between gap-3">
        <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          affected resources
        </div>
        <span className="text-meta font-mono tabular-nums text-muted-foreground">{resources.length}</span>
      </header>
      <div className="max-h-64 overflow-y-auto px-4 py-2 space-y-0.5">
        {resources.map(r => (
          <div key={r} className="text-meta font-mono text-muted-foreground">{r}</div>
        ))}
      </div>
    </section>
  )
}

function UniqueIpsCard({ ips }: { ips: string[] }) {
  return (
    <section className="border border-border bg-card">
      <header className="px-4 py-2.5 border-b border-border flex items-baseline justify-between gap-3">
        <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          unique source ips
        </div>
        <span className="text-meta font-mono tabular-nums text-muted-foreground">{ips.length}</span>
      </header>
      <div className="px-4 py-3 flex flex-wrap gap-1.5">
        {ips.map(ip => (
          <span key={ip} className="px-1.5 py-0.5 text-meta font-mono border border-border bg-card text-fg-secondary">
            {ip}
          </span>
        ))}
      </div>
    </section>
  )
}

function TimelineCard({ timeline }: { timeline: BreachTimelineEntry[] }) {
  return (
    <section className="border border-border bg-card">
      <header className="px-4 py-2.5 border-b border-border flex items-baseline justify-between gap-3">
        <div>
          <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            event timeline
          </div>
          <p className="text-meta text-fg-secondary mt-0.5">
            Most-recent first.  Capped at 500 events; use /audit for full pagination.
          </p>
        </div>
        <span className="text-meta font-mono tabular-nums text-muted-foreground shrink-0">{timeline.length}</span>
      </header>
      <div className="px-4 py-3">
        {timeline.length === 0 ? (
          <p className="text-body text-muted-foreground">
            No audit events matched these principals in the selected window.
          </p>
        ) : (
          <div className="max-h-96 overflow-y-auto border border-border divide-y divide-border/40">
            {timeline.map((e, i) => (
              <div key={`${e.ts}-${i}`} className="px-3 py-2 text-meta font-mono">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground shrink-0">{fmtDateTime(e.ts)}</span>
                  <Chip tone={isDenyOutcome(e.outcome) ? "danger" : "muted"}>
                    {e.outcome || e.event_type}
                  </Chip>
                </div>
                <div className="mt-1 flex items-center gap-2">
                  <span className="text-foreground">{e.action}</span>
                  <span className="text-muted-foreground">·</span>
                  <span className="text-muted-foreground truncate">{e.resource_id ?? e.resource}</span>
                </div>
                {e.source_ip && (
                  <div className="text-meta text-muted-foreground mt-0.5">
                    from {e.source_ip}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  )
}
