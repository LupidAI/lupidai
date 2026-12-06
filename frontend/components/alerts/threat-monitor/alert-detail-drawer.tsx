"use client"

/**
 * AlertDetailDrawer — the right-hand panel for one alert: Detail (rule,
 * contributing events, fields, timeline), Actions (resolve, rule, links),
 * Related (other alerts from the same agent) and Raw (JSON).
 *
 * Section labels are sans; literal machine values (IDs, timestamps,
 * predicates, JSON) stay mono (Principle 2).
 */

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Activity,
  ArrowUpRight,
  Ban,
  Check,
  Copy,
  ExternalLink,
  Loader2,
  OctagonAlert,
  Terminal,
  X,
} from "lucide-react"

import { agentPageHref } from "@/components/agent/endpoint-agent-identity"
import { AlertListRow } from "@/components/alerts/alert-list-row"
import { EmptyState } from "@/components/empty-state"
import { PermissionGate } from "@/components/permission-gate"
import { ThreatGraph } from "@/components/threat-graph"
import { Button } from "@/components/ui/button"
import { StatusBadge } from "@/components/ui/status-badge"
import { useProjectContext } from "@/contexts/project-context"
import { useFocusTrap } from "@/hooks/use-focus-trap"
import { encodeRuleDraft, predicateToText, ruleDraftFromAlert } from "@/lib/alert-rule-dsl"
import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import type { Alert } from "@/lib/types"
import { cn } from "@/lib/utils"

import {
  alertRuleHref,
  alertRuleId,
  alertSource,
  auditDeepLink,
  evidenceWindow,
  isRuleSourced,
} from "./model"

const SECTION_LABEL = "font-sans text-meta font-medium text-fg-secondary"
const FIELD_LABEL = "font-sans text-meta text-fg-tertiary"

// ─── Source badge ──────────────────────────────────────────────────────

/** "Custom rule" (deep-linking to the rule when known) or "Built-in". */
export function AlertSourceBadge({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  const src = alertSource(alert)
  const ruleId = src === "tenant_rule" ? alertRuleId(alert) : null
  const cls = cn(
    "inline-flex h-5 shrink-0 items-center gap-1 rounded-full border px-2 font-sans text-meta font-medium",
    src === "tenant_rule"
      ? "border-primary/30 bg-primary/10 text-primary"
      : "border-border bg-surface-2 text-fg-secondary",
  )
  const title =
    src === "tenant_rule"
      ? ruleId
        ? "Raised by a custom alert rule — open the rule"
        : "Raised by a custom alert rule"
      : "Raised by a built-in rule"
  const label = src === "tenant_rule" ? <span data-testid="alert-type-rule">Custom rule</span> : "Built-in"
  if (ruleId) {
    return (
      <Link
        href={alertRuleHref(project.workspace_id, project.project_id, ruleId)}
        data-testid={`alert-source-${src}`}
        className={cn(cls, "hover:underline")}
        title={title}
        onClick={(e) => e.stopPropagation()}
      >
        {label}
      </Link>
    )
  }
  return (
    <span data-testid={`alert-source-${src}`} className={cls} title={title}>
      {label}
    </span>
  )
}

// ─── Queries ───────────────────────────────────────────────────────────

function useRuleQuery(ruleId: string | null) {
  const { project } = useProjectContext()
  return useQuery({
    queryKey: ["project", project.project_id, "alert-rule", ruleId],
    queryFn: () => api.alertRules.get(ruleId as string),
    enabled: ruleId != null && ruleId !== "",
    staleTime: 30_000,
  })
}

// Both the Detail "Contributing events" list and the Raw "Occurrences"
// JSON reuse this exact key so the fetch is deduped across tabs.
function useEvidenceQuery(ruleId: string | null, win: { from: string; to: string }) {
  const { project } = useProjectContext()
  return useQuery({
    queryKey: ["project", project.project_id, "alert-evidence", ruleId, win.from, win.to],
    queryFn: () => api.alertRules.evidence(ruleId as string, { from: win.from, to: win.to, limit: 100 }),
    enabled: ruleId != null && ruleId !== "",
    staleTime: 30_000,
  })
}

// ─── Detail tab sections ───────────────────────────────────────────────

function RuleSection({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  const ruleId = alertRuleId(alert)
  const { data: rule, isLoading, isError, error } = useRuleQuery(ruleId)
  const win = evidenceWindow(alert)

  return (
    <section data-testid="rule-section">
      <p className={cn(SECTION_LABEL, "mb-3")}>Rule</p>
      <div className="space-y-3 rounded-md border border-border bg-surface-2/40 px-4 py-3">
        <div>
          <p className={cn(FIELD_LABEL, "mb-1")}>Source rule</p>
          {ruleId ? (
            <Link
              href={alertRuleHref(project.workspace_id, project.project_id, ruleId)}
              data-testid="rule-section-name-link"
              className="inline-flex items-center gap-1 break-all font-sans text-body font-semibold text-primary underline-offset-4 hover:underline"
            >
              {isLoading ? ruleId : (rule?.name ?? ruleId)}
              <ArrowUpRight className="size-3 shrink-0" aria-hidden />
            </Link>
          ) : (
            <span className="font-sans text-body text-fg-secondary">This alert does not record which rule raised it.</span>
          )}
        </div>

        {isError && (
          <p className="font-sans text-body text-status-danger-fg" data-testid="rule-section-error">
            Could not load the rule: {error instanceof Error ? error.message : "unknown error"}
          </p>
        )}

        {rule && (
          <>
            <div>
              <p className={cn(FIELD_LABEL, "mb-1")}>Condition</p>
              <code
                data-testid="rule-section-predicate"
                className="block break-words rounded border border-border bg-card px-3 py-2 font-mono text-meta leading-relaxed text-foreground"
              >
                {predicateToText(rule.match_predicate)}
              </code>
            </div>
            <div
              data-testid="rule-section-metrics"
              className="flex flex-wrap items-center gap-x-4 gap-y-1 font-sans text-meta text-fg-secondary"
            >
              <span>
                <span className="text-fg-tertiary">Metric</span>{" "}
                <span className="font-mono text-foreground">
                  {rule.metric}
                  {rule.metric_arg ? `(${rule.metric_arg})` : ""}
                </span>
              </span>
              <span>
                <span className="text-fg-tertiary">Window</span>{" "}
                <span className="font-mono text-foreground">{rule.window_secs}s</span>
              </span>
              <span>
                <span className="text-fg-tertiary">Threshold</span>{" "}
                <span className="font-mono text-foreground">{rule.threshold}</span>
              </span>
            </div>
          </>
        )}

        <div className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-1 border-t border-border pt-2 font-sans text-meta">
          <span className="text-fg-tertiary">Firing window</span>
          <span className="break-all font-mono text-foreground">
            {fmtDateTime(win.from)} → {fmtDateTime(win.to)}
          </span>
          <span className="text-fg-tertiary">Occurrences</span>
          <span className="font-mono tabular-nums text-foreground">{alert.occurrence_count ?? 1}</span>
        </div>
      </div>
    </section>
  )
}

function ContributingEventsSection({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  const ruleId = alertRuleId(alert)
  const win = evidenceWindow(alert)
  const { data, isLoading, isError, error } = useEvidenceQuery(ruleId, win)

  return (
    <section data-testid="contributing-events-section">
      <p className={cn(SECTION_LABEL, "mb-3")}>Contributing events</p>

      {isLoading && (
        <div className="flex items-center gap-2 px-1 py-3 font-sans text-meta text-fg-secondary">
          <Loader2 className="size-3 animate-spin" aria-hidden /> Loading events…
        </div>
      )}

      {isError && (
        <p className="px-1 py-3 font-sans text-body text-status-danger-fg" data-testid="contributing-events-error">
          Could not load contributing events: {error instanceof Error ? error.message : "unknown error"}
        </p>
      )}

      {data && data.events.length === 0 && (
        <p className="px-1 py-3 font-sans text-body text-fg-secondary" data-testid="contributing-events-empty">
          No matching events in the window.
        </p>
      )}

      {data && data.events.length > 0 && (
        <div className="overflow-hidden rounded-md border border-border">
          <table className="w-full font-sans text-meta" data-testid="contributing-events-table">
            <thead>
              <tr className="bg-surface-2 text-fg-secondary">
                <th className="px-3 py-1.5 text-left font-medium">Time</th>
                <th className="px-3 py-1.5 text-left font-medium">Event</th>
                <th className="px-3 py-1.5 text-left font-medium">Agent</th>
                <th className="px-3 py-1.5 text-left font-medium">Tool</th>
                <th className="px-3 py-1.5 text-left font-medium">Outcome</th>
                <th className="px-3 py-1.5 text-left font-medium">Resource</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((e) => (
                <tr key={e.event_id} className="border-t border-border hover:bg-surface-2/60">
                  <td className="whitespace-nowrap px-3 py-1.5 align-top font-mono tabular-nums text-fg-secondary">
                    <Link
                      href={auditDeepLink(project.workspace_id, project.project_id, e.agent_id, win)}
                      className="underline-offset-4 hover:underline"
                      data-testid="contributing-event-link"
                    >
                      {fmtDateTime(e.ts)}
                    </Link>
                  </td>
                  <td className="px-3 py-1.5 align-top font-mono text-foreground">{e.event_type}</td>
                  <td className="px-3 py-1.5 align-top font-mono text-fg-secondary" title={e.agent_id ?? ""}>
                    {e.agent_id ? e.agent_id.slice(0, 8) : "—"}
                  </td>
                  <td className="px-3 py-1.5 align-top font-mono text-foreground">{e.tool ?? "—"}</td>
                  <td className="px-3 py-1.5 align-top text-foreground">
                    {e.outcome ? <StatusBadge domain="outcome" value={e.outcome} variant="dot" /> : "—"}
                  </td>
                  <td className="break-all px-3 py-1.5 align-top font-mono text-fg-secondary">{e.resource ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {data && (
        <p className="mt-2 px-1 font-sans text-eyebrow text-fg-tertiary" data-testid="contributing-events-note">
          {data.note}
        </p>
      )}
    </section>
  )
}

function IncidentFields({ alert, omit = [] }: { alert: Alert; omit?: string[] }) {
  return (
    <section>
      <p className={cn(SECTION_LABEL, "mb-3")}>Fields</p>
      <div className="space-y-1.5 font-sans text-meta">
        {alert.agent_id && (
          <div className="grid grid-cols-[9rem_1fr] items-start gap-3">
            <span className="text-fg-tertiary">Agent</span>
            <span className="break-all font-mono leading-relaxed text-foreground">{alert.agent_id}</span>
          </div>
        )}
        {Object.entries(alert.detail)
          .filter(([k, v]) => v != null && v !== "" && !omit.includes(k))
          .map(([k, v]) => (
            <div key={k} className="grid grid-cols-[9rem_1fr] items-start gap-3">
              <span className="truncate font-mono text-fg-tertiary" title={k}>
                {k}
              </span>
              <span className="break-all font-mono leading-relaxed text-foreground">
                {Array.isArray(v) ? v.join(", ") : typeof v === "string" ? v : JSON.stringify(v)}
              </span>
            </div>
          ))}
        {alert.acked_at && (
          <div className="mt-2 grid grid-cols-[9rem_1fr] items-start gap-3 border-t border-border pt-2">
            <span className="text-fg-tertiary">Resolved at</span>
            <span className="font-mono text-foreground">{fmtDateTime(alert.acked_at)}</span>
          </div>
        )}
        {alert.acked_by && (
          <div className="grid grid-cols-[9rem_1fr] items-start gap-3">
            <span className="text-fg-tertiary">Resolved by</span>
            <span className="font-mono text-foreground">{alert.acked_by}</span>
          </div>
        )}
      </div>
    </section>
  )
}

function Timeline({ alert }: { alert: Alert }) {
  return (
    <section>
      <p className={cn(SECTION_LABEL, "mb-4")}>Timeline</p>
      <div className="relative pl-5">
        <div className="absolute bottom-2 left-[7px] top-2 w-px bg-border" />
        <div className="space-y-5">
          <div className="flex items-start gap-3">
            <span
              className={cn(
                "mt-0.5 flex size-2.5 shrink-0 rounded-full",
                alert.acked ? "bg-fg-tertiary" : "bg-status-danger-fg",
              )}
            />
            <div>
              <p className="font-sans text-body leading-tight text-foreground">Alert raised</p>
              <p className="mt-0.5 font-mono text-meta tabular-nums text-fg-secondary">{fmtDateTime(alert.ts)}</p>
            </div>
          </div>
          {alert.acked_at ? (
            <div className="flex items-start gap-3">
              <span className="mt-0.5 flex size-2.5 shrink-0 rounded-full bg-status-ok-fg" />
              <div>
                <p className="font-sans text-body leading-tight text-status-ok-fg">
                  Resolved{alert.acked_by ? ` by ${alert.acked_by.split("@")[0]}` : ""}
                </p>
                <p className="mt-0.5 font-mono text-meta tabular-nums text-fg-secondary">{fmtDateTime(alert.acked_at)}</p>
              </div>
            </div>
          ) : (
            <div className="flex items-start gap-3">
              <span className="mt-0.5 flex size-2.5 shrink-0 rounded-full border border-border bg-surface-2" />
              <p className="font-sans text-body leading-tight text-fg-secondary">Waiting to be resolved</p>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}

function AgentLinks({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  const wsId = project.workspace_id
  const pId = project.project_id
  if (!alert.agent_id) return null
  const base = `/workspaces/${wsId}/projects/${pId}`
  const links = [
    { href: agentPageHref(`${base}/agent`, alert.agent_id), icon: Activity, label: "Agent", sub: "Registration, tools, status" },
    {
      href: `${base}/audit?agent=${alert.agent_id}&after=${encodeURIComponent(new Date(new Date(alert.ts).getTime() - 3_600_000).toISOString())}`,
      icon: Terminal,
      label: "Activity",
      sub: "The hour around this alert",
    },
    { href: `${base}/sessions?agent=${alert.agent_id}`, icon: ExternalLink, label: "Sessions", sub: "Live activity" },
  ] as const
  return (
    <section>
      <p className={cn(SECTION_LABEL, "mb-3")}>Investigate</p>
      <div className="space-y-1.5">
        {links.map(({ href, icon: Icon, label, sub }) => (
          <Link
            key={href}
            href={href}
            className="group flex items-center gap-3 rounded-md border border-border bg-surface-2/40 px-3 py-2 transition-colors hover:bg-surface-2"
          >
            <Icon className="size-3.5 shrink-0 text-fg-secondary" aria-hidden />
            <span className="font-sans text-body font-medium text-foreground">{label}</span>
            <span className="min-w-0 flex-1 truncate font-sans text-meta text-fg-secondary">{sub}</span>
            <ArrowUpRight className="size-3.5 shrink-0 text-fg-tertiary transition-colors group-hover:text-foreground" aria-hidden />
          </Link>
        ))}
      </div>
    </section>
  )
}

function DrawerDetailTab({ alert }: { alert: Alert }) {
  if (isRuleSourced(alert)) {
    return (
      <div className="space-y-6 p-4">
        <RuleSection alert={alert} />
        <ContributingEventsSection alert={alert} />
        <IncidentFields alert={alert} omit={["source"]} />
        <Timeline alert={alert} />
      </div>
    )
  }
  return <DrawerDetailTabSystem alert={alert} />
}

function DrawerDetailTabSystem({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  return (
    <div className="space-y-6 p-4">
      <section data-testid="threat-graph-section">
        <ThreatGraph alert={alert} wsId={project.workspace_id} pId={project.project_id} />
      </section>
      <IncidentFields alert={alert} />
      <AgentLinks alert={alert} />
      <Timeline alert={alert} />
    </div>
  )
}

// ─── Actions tab ───────────────────────────────────────────────────────

function DrawerActionsTab({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  const wsId = project.workspace_id
  const pId = project.project_id
  const qc = useQueryClient()
  const ackMut = useMutation({
    mutationFn: () => api.alerts.ack(wsId, pId, alert.alert_id),
    onSuccess: () => {
      toast.success("Alert resolved")
      qc.invalidateQueries({ queryKey: ["project", pId, "alerts"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })
  const ruleId = alertRuleId(alert)

  return (
    <div className="space-y-6 p-4">
      <section>
        <p className={cn(SECTION_LABEL, "mb-3")}>Response</p>
        {!alert.acked ? (
          <PermissionGate minRole="operator">
            <Button className="w-full" onClick={() => ackMut.mutate()} disabled={ackMut.isPending}>
              {ackMut.isPending ? <Loader2 aria-hidden className="animate-spin" /> : <Check aria-hidden />}
              {ackMut.isPending ? "Resolving…" : "Resolve alert"}
            </Button>
          </PermissionGate>
        ) : (
          <div className="flex items-center gap-2 rounded-md border border-border bg-surface-2/40 px-3 py-2 font-sans text-body text-fg-secondary">
            <Check className="size-3.5 shrink-0 text-status-ok-fg" aria-hidden />
            Resolved{alert.acked_by ? ` by ${alert.acked_by.split("@")[0]}` : ""}
          </div>
        )}
      </section>

      {/* For a rule-sourced alert, "create a rule from this alert" would
          clone a rule that already exists, so link to the source rule's
          editor instead. */}
      <section>
        <p className={cn(SECTION_LABEL, "mb-3")}>Detection</p>
        <PermissionGate minRole="operator">
          {isRuleSourced(alert) ? (
            ruleId ? (
              <Button variant="outline" className="w-full justify-start" render={<Link href={alertRuleHref(wsId, pId, ruleId)} data-testid="edit-source-rule" />}>
                <Activity aria-hidden />
                <span className="flex-1 text-left">Edit the source rule</span>
                <ArrowUpRight aria-hidden className="text-fg-tertiary" />
              </Button>
            ) : (
              <p className="px-1 font-sans text-body text-fg-secondary" data-testid="edit-source-rule-missing">
                This alert does not record which rule raised it.
              </p>
            )
          ) : (
            <Button
              variant="outline"
              className="w-full justify-start"
              render={
                <Link
                  href={`/alert-rules/new?draft=${encodeRuleDraft(
                    ruleDraftFromAlert({ alert_type: alert.alert_type, agent_id: alert.agent_id, severity: alert.severity }),
                  )}`}
                  data-testid="create-rule-from-alert"
                />
              }
            >
              <Activity aria-hidden />
              <span className="flex-1 text-left">Create a rule from this alert</span>
              <ArrowUpRight aria-hidden className="text-fg-tertiary" />
            </Button>
          )}
        </PermissionGate>
      </section>

      <AgentLinks alert={alert} />

      {alert.agent_id && (
        <section>
          <p className={cn(SECTION_LABEL, "mb-3")}>Contain</p>
          <div className="space-y-1.5">
            <PermissionGate minRole="operator">
              <Button
                variant="outline"
                className="w-full justify-start"
                render={<Link href={`/workspaces/${wsId}/projects/${pId}/agent?action=quarantine`} />}
              >
                <OctagonAlert aria-hidden className="text-status-warn-fg" />
                <span className="flex-1 text-left">Quarantine agent</span>
                <ArrowUpRight aria-hidden className="text-fg-tertiary" />
              </Button>
            </PermissionGate>
            <PermissionGate minRole="admin">
              <Button
                variant="destructive"
                className="w-full justify-start"
                render={<Link href={`/workspaces/${wsId}/projects/${pId}/agent?action=revoke`} />}
              >
                <Ban aria-hidden />
                <span className="flex-1 text-left">Revoke agent token</span>
                <ArrowUpRight aria-hidden />
              </Button>
            </PermissionGate>
          </div>
        </section>
      )}
    </div>
  )
}

// ─── Related tab ───────────────────────────────────────────────────────

function DrawerRelatedTab({ alert, allAlerts, onOpen }: { alert: Alert; allAlerts: Alert[]; onOpen: (a: Alert) => void }) {
  const related = useMemo(
    () => allAlerts.filter((a) => a.agent_id && a.agent_id === alert.agent_id && a.alert_id !== alert.alert_id),
    [allAlerts, alert],
  )

  if (!alert.agent_id) {
    return (
      <EmptyState
        variant="panel"
        tone="neutral"
        title="No agent on this alert"
        description="Related alerts are found by agent, and this alert does not name one."
      />
    )
  }

  if (related.length === 0) {
    return (
      <EmptyState
        variant="panel"
        tone="success"
        title="No other alerts from this agent"
        description="Nothing else in the current window involves this agent."
      />
    )
  }

  return (
    <div className="p-2">
      <p className="px-2 pb-2 pt-1 font-sans text-meta text-fg-secondary">
        {related.length} other {related.length === 1 ? "alert" : "alerts"} from this agent
      </p>
      <div className="divide-y divide-border/60 rounded-md border border-border">
        {related.map((r) => (
          <AlertListRow key={r.alert_id} alert={r} scope="project" onSelect={() => onOpen(r)} />
        ))}
      </div>
    </div>
  )
}

// ─── Raw tab ───────────────────────────────────────────────────────────

function CopyButton({ text, testId }: { text: string; testId?: string }) {
  const [copied, setCopied] = useState(false)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(
    () => () => {
      if (timerRef.current) clearTimeout(timerRef.current)
    },
    [],
  )
  return (
    <Button
      variant="ghost"
      size="xs"
      data-testid={testId}
      onClick={() => {
        void navigator.clipboard.writeText(text)
        setCopied(true)
        if (timerRef.current) clearTimeout(timerRef.current)
        timerRef.current = setTimeout(() => setCopied(false), 2000)
      }}
    >
      {copied ? <Check aria-hidden className="text-status-ok-fg" /> : <Copy aria-hidden />}
      {copied ? "Copied" : "Copy"}
    </Button>
  )
}

const PRE_CLASS =
  "max-h-[45vh] overflow-auto rounded-md border border-border bg-surface-2/40 px-4 py-3 font-mono text-meta leading-relaxed text-foreground"

function JsonBlock({ title, value, testId }: { title: ReactNode; value: unknown; testId?: string }) {
  const json = JSON.stringify(value, null, 2)
  return (
    <section className="space-y-2" data-testid={testId}>
      <div className="flex items-center justify-between">
        <span className={SECTION_LABEL}>{title}</span>
        <CopyButton text={json} />
      </div>
      <pre className={PRE_CLASS}>{json}</pre>
    </section>
  )
}

function RawOccurrencesSection({ alert }: { alert: Alert }) {
  const ruleId = alertRuleId(alert)
  const win = evidenceWindow(alert)
  const { data, isLoading, isError, error } = useEvidenceQuery(ruleId, win)

  return (
    <section className="space-y-2" data-testid="raw-occurrences-section">
      <div className="flex items-center justify-between">
        <span className={SECTION_LABEL}>Occurrences{data ? ` (${data.count_returned})` : ""}</span>
        {data && data.events.length > 0 && (
          <CopyButton text={JSON.stringify(data.events, null, 2)} testId="raw-occurrences-copy" />
        )}
      </div>
      {isLoading && (
        <div className="flex items-center gap-2 px-1 py-3 font-sans text-meta text-fg-secondary">
          <Loader2 className="size-3 animate-spin" aria-hidden /> Loading occurrences…
        </div>
      )}
      {isError && (
        <p className="px-1 py-3 font-sans text-body text-status-danger-fg" data-testid="raw-occurrences-error">
          Could not load occurrences: {error instanceof Error ? error.message : "unknown error"}
        </p>
      )}
      {data && data.events.length === 0 && (
        <p className="px-1 py-3 font-sans text-body text-fg-secondary" data-testid="raw-occurrences-empty">
          No matching events in the window.
        </p>
      )}
      {data && data.events.length > 0 && <pre className={PRE_CLASS}>{JSON.stringify(data.events, null, 2)}</pre>}
      {data && (
        <p className="px-1 font-sans text-eyebrow text-fg-tertiary" data-testid="raw-occurrences-note">
          {data.note}
        </p>
      )}
    </section>
  )
}

function DrawerRawTab({ alert }: { alert: Alert }) {
  const { project } = useProjectContext()
  const ruleSourced = isRuleSourced(alert)
  const ruleId = alertRuleId(alert)
  // The core row without the detail payload — detail gets its own block.
  const { detail: _detail, ...alertCore } = alert
  void _detail

  return (
    <div className="space-y-5 p-4">
      {ruleSourced && ruleId && (
        <Link
          href={alertRuleHref(project.workspace_id, project.project_id, ruleId)}
          data-testid="raw-view-rule-link"
          className="inline-flex items-center gap-1 font-sans text-body text-primary underline-offset-4 hover:underline"
        >
          View rule <ArrowUpRight className="size-3" aria-hidden />
        </Link>
      )}
      <JsonBlock title="Alert" value={alertCore} testId="raw-alert-section" />
      <JsonBlock title="Detail payload" value={alert.detail} testId="raw-detail-section" />
      {ruleSourced && <RawOccurrencesSection alert={alert} />}
    </div>
  )
}

// ─── Drawer ────────────────────────────────────────────────────────────

type DrawerTab = "detail" | "actions" | "related" | "raw"

export interface AlertDetailDrawerProps {
  alert: Alert
  allAlerts: Alert[]
  onClose: () => void
  /** Open another alert in this drawer (from the Related tab). */
  onOpenAlert?: (a: Alert) => void
}

export function AlertDetailDrawer(props: AlertDetailDrawerProps) {
  // Keyed on the alert so tab + focus state reset when another alert opens.
  return <DrawerPanel key={props.alert.alert_id} {...props} />
}

function DrawerPanel({ alert, allAlerts, onClose, onOpenAlert }: AlertDetailDrawerProps) {
  const [tab, setTab] = useState<DrawerTab>("detail")

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose()
    }
    window.addEventListener("keydown", handler)
    return () => window.removeEventListener("keydown", handler)
  }, [onClose])

  const relatedCount = useMemo(
    () => allAlerts.filter((a) => a.agent_id && a.agent_id === alert.agent_id && a.alert_id !== alert.alert_id).length,
    [allAlerts, alert],
  )

  const TABS: { id: DrawerTab; label: string; badge?: number }[] = [
    { id: "detail", label: "Detail" },
    { id: "actions", label: "Actions" },
    { id: "related", label: "Related", badge: relatedCount > 0 ? relatedCount : undefined },
    { id: "raw", label: "Raw" },
  ]

  // W3C APG modal dialog: focus moves to the close button on open, Tab is
  // trapped in the panel and focus returns to the trigger on close.
  const titleId = `alert-detail-title-${alert.alert_id}`
  const closeBtnRef = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    closeBtnRef.current?.focus()
  }, [])
  const panelRef = useFocusTrap<HTMLDivElement>(true)
  const status = alert.status ?? (alert.acked ? "resolved" : "open")

  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/15 dark:bg-black/35" onClick={onClose} aria-hidden />

      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        data-testid="alert-detail-drawer"
        className={cn(
          "fixed bottom-0 right-0 top-0 z-50 flex w-full max-w-[95vw] flex-col sm:w-[560px]",
          "border-l border-border bg-card shadow-card",
          "animate-in slide-in-from-right duration-150",
        )}
      >
        <div className="flex shrink-0 items-start gap-3 border-b border-border px-4 py-3">
          <div className="min-w-0 flex-1">
            <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
              <StatusBadge domain="severity" value={alert.severity} />
              {status !== "open" && <StatusBadge domain="alert_status" value={status} />}
              <AlertSourceBadge alert={alert} />
            </div>
            <h2
              id={titleId}
              className={cn(
                "truncate font-sans text-subhead font-semibold leading-snug",
                alert.acked ? "text-fg-secondary" : "text-foreground",
              )}
            >
              {alert.title}
            </h2>
          </div>
          <Button ref={closeBtnRef} variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close detail panel">
            <X aria-hidden />
          </Button>
        </div>

        <div role="tablist" aria-label="Alert sections" className="mx-2 flex shrink-0 items-end gap-2 border-b border-border">
          {TABS.map((t) => {
            const selected = tab === t.id
            return (
              <button
                key={t.id}
                role="tab"
                type="button"
                aria-selected={selected}
                aria-controls={`alert-tabpanel-${t.id}`}
                id={`alert-tab-${t.id}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => setTab(t.id)}
                className={cn(
                  "relative min-w-0 flex-1 truncate px-1 py-2 text-center font-sans text-meta leading-none transition-colors",
                  "after:absolute after:bottom-[-1px] after:left-0 after:right-0 after:h-[2px] after:transition-colors",
                  selected
                    ? "font-semibold text-foreground after:bg-primary"
                    : "text-fg-secondary hover:text-foreground after:bg-transparent",
                )}
              >
                <span className="inline-flex items-center justify-center gap-1.5">
                  {t.label}
                  {t.badge !== undefined && (
                    <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-surface-2 px-1 font-sans text-eyebrow tabular-nums text-fg-secondary">
                      {t.badge}
                    </span>
                  )}
                </span>
              </button>
            )
          })}
        </div>

        <div className="flex-1 overflow-y-auto">
          {tab === "detail" && (
            <div role="tabpanel" id="alert-tabpanel-detail" aria-labelledby="alert-tab-detail">
              <DrawerDetailTab alert={alert} />
            </div>
          )}
          {tab === "actions" && (
            <div role="tabpanel" id="alert-tabpanel-actions" aria-labelledby="alert-tab-actions">
              <DrawerActionsTab alert={alert} />
            </div>
          )}
          {tab === "related" && (
            <div role="tabpanel" id="alert-tabpanel-related" aria-labelledby="alert-tab-related">
              <DrawerRelatedTab alert={alert} allAlerts={allAlerts} onOpen={(a) => onOpenAlert?.(a)} />
            </div>
          )}
          {tab === "raw" && (
            <div role="tabpanel" id="alert-tabpanel-raw" aria-labelledby="alert-tab-raw">
              <DrawerRawTab alert={alert} />
            </div>
          )}
        </div>

        <div className="flex shrink-0 items-center justify-between border-t border-border bg-surface-2/40 px-4 py-2 font-mono text-meta tabular-nums text-fg-tertiary">
          <span>{alert.alert_id}</span>
          <span>{fmtDateTime(alert.ts)}</span>
        </div>
      </div>
    </>
  )
}
