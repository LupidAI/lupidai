"use client"

/**
 * Custom alert-rule list, built to scale to thousands of rules.
 *
 * Server-side pagination + search + filter + sort (GET /alert-rules now
 * takes limit/offset/search/enabled/severity/plane/fired/sort_*). State
 * is URL-backed (shareable, back-button-safe) and debounced; TanStack
 * Query keeps the previous page visible while the next loads. The stat
 * band reads the server's GLOBAL summary so it stays correct even though
 * only one page of rows is fetched. The Detection Pressure Field + the
 * table render the current page only — bounded work regardless of N.
 *
 * Server state lives only in React Query. Every pre-existing data-testid
 * and behaviour (table, row links, triggered cell, delete dialog, stat
 * tiles, new-rule buttons) is preserved verbatim.
 */

import {
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react"
import Link from "next/link"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import {
  useQuery,
  useMutation,
  useQueryClient,
  keepPreviousData,
} from "@tanstack/react-query"
import { toast } from "sonner"
import { useProjectContext } from "@/contexts/project-context"
import { useProjectBasePath } from "@/lib/project-path"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import {
  Plus,
  Trash2,
  Search,
  X,
  Copy,
  Power,
  PowerOff,
  Loader2,
  SlidersHorizontal,
  ArrowRight,
  Ghost,
  ScanEye,
  ShieldCheck,
  TimerOff,
  TrendingUp,
  WifiOff,
  type LucideIcon,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { ENTITY_ICONS } from "@/lib/entity-icons"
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
import { PermissionGate } from "@/components/permission-gate"
import { Pagination } from "@/components/pagination"
import { DetectionPressureField } from "@/components/alert-rules/detection-pressure-field"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"
import type {
  AlertRule,
  AlertRuleLeaf,
  AlertRuleLeafOp,
  AlertRulePredicate,
  AlertRulesListParams,
  UpsertAlertRuleRequest,
} from "@/lib/types"
import { encodeRuleDraft } from "@/lib/alert-rule-dsl"

const SEV_CLS: Record<string, string> = {
  critical: "bg-rose-500/10 text-rose-700 dark:text-rose-400",
  warning: "bg-amber-500/10 text-amber-700 dark:text-amber-400",
  info: "bg-sky-500/10 text-sky-700 dark:text-sky-400",
}

type EnabledFilter = "all" | "on" | "off"
type SeverityFilter = "all" | "critical" | "warning" | "info"
type PlaneFilter = "all" | "auto" | "streaming" | "scheduled"
type FiredFilter = "all" | "fired" | "never"
/**
 * Managed-by filter. Filtering is client-side until the backend
 * `is_system` projection ships; `is_system` is currently always
 * `undefined`, so today `system` returns no rows and `operator` returns
 * every row — exactly the intended pre-backend state.
 */
type ManagedFilter = "all" | "operator" | "system"
type SortBy = "name" | "updated" | "created" | "threshold" | "severity"
type SortDir = "asc" | "desc"

const PAGE_SIZE_DEFAULT = 25
const PAGE_SIZES = [25, 50, 100, 200]

// URL params are attacker-controllable strings; validate every one
// against its allowed set rather than `as`-casting (a type lie that
// would push e.g. `?sort=DROP` straight into the request).
const ENABLED_OPTS: EnabledFilter[] = ["all", "on", "off"]
const SEVERITY_OPTS: SeverityFilter[] = [
  "all",
  "critical",
  "warning",
  "info",
]
const PLANE_OPTS: PlaneFilter[] = ["all", "auto", "streaming", "scheduled"]
const FIRED_OPTS: FiredFilter[] = ["all", "fired", "never"]
const MANAGED_OPTS: ManagedFilter[] = ["all", "operator", "system"]
/** The only sort combinations the UI offers — also the single source of
 *  truth for the `<select>` options, so the controlled value can never
 *  diverge from the rendered options. */
const SORT_SELECT: { value: string; label: string }[] = [
  { value: "name:asc", label: "name ↑" },
  { value: "name:desc", label: "name ↓" },
  { value: "severity:asc", label: "severity" },
  { value: "threshold:desc", label: "threshold ↓" },
  { value: "updated:desc", label: "recently updated" },
  { value: "created:desc", label: "recently created" },
]

function pick<T extends string>(
  raw: string,
  allowed: readonly T[],
  fallback: T,
): T {
  return (allowed as readonly string[]).includes(raw)
    ? (raw as T)
    : fallback
}

/** AlertRule → the upsert body (server-owned fields dropped). Shared by
 *  the row enable/disable toggle and Duplicate. */
function toUpsert(r: AlertRule): UpsertAlertRuleRequest {
  return {
    name: r.name,
    enabled: r.enabled,
    match_predicate: r.match_predicate,
    metric: r.metric,
    metric_arg: r.metric_arg ?? null,
    group_by: r.group_by ?? null,
    window_secs: r.window_secs,
    threshold: r.threshold,
    plane: r.plane,
    schedule_secs: r.schedule_secs ?? null,
    action: r.action,
  }
}

function StatTile({
  label,
  value,
  tone,
  testid,
}: {
  label: string
  value: number
  tone?: "default" | "danger" | "ok"
  testid: string
}) {
  return (
    <div
      data-testid={testid}
      className="flex flex-col gap-0.5 rounded-md border border-border bg-card px-4 py-3 min-w-[7.5rem]"
    >
      <span className="text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
        {label}
      </span>
      <span
        className={cn(
          "text-2xl font-semibold tabular-nums",
          tone === "danger" && value > 0
            ? "text-rose-600 dark:text-rose-400"
            : tone === "ok" && value > 0
              ? "text-emerald-600 dark:text-emerald-400"
              : "text-foreground",
        )}
      >
        {value}
      </span>
    </div>
  )
}

// ─── Starter templates (empty state) ──────────────────────────────────────
//
// Five common detections an operator reaches for first (UX-38 / UX-09).
// Each prefills the existing rule editor through `?draft=` — nothing is
// saved until the operator reviews it, and every template starts disabled.
// Event types are real `VALID_EVENT_TYPES` entries so the upsert validator
// accepts the draft as-is.

interface StarterTemplate {
  id: string
  title: string
  description: string
  icon: LucideIcon
  rule: UpsertAlertRuleRequest
}

function tplLeaf(
  field: string,
  op: AlertRuleLeafOp,
  value: string | string[],
): AlertRulePredicate {
  return { leaf: { field: field as AlertRuleLeaf["field"], op, value } }
}

function tplRule(
  name: string,
  match_predicate: AlertRulePredicate,
  opts: {
    window_secs: number
    threshold: number
    alert_type: string
    severity: "info" | "warning" | "critical"
    title: string
  },
): UpsertAlertRuleRequest {
  return {
    name,
    enabled: false,
    match_predicate,
    metric: "count",
    metric_arg: null,
    group_by: null,
    window_secs: opts.window_secs,
    threshold: opts.threshold,
    plane: "auto",
    schedule_secs: null,
    action: {
      alert_type: opts.alert_type,
      severity: opts.severity,
      title_template: opts.title,
      dedup_key_template: `{{tenant_id}}:${opts.alert_type}`,
      suppress_system: false,
    },
  }
}

const STARTER_TEMPLATES: readonly StarterTemplate[] = [
  {
    id: "denial-spike",
    title: "Spike in denials",
    description: "20 or more blocked requests or tool calls within 5 minutes.",
    icon: TrendingUp,
    rule: tplRule(
      "Spike in denials",
      tplLeaf("event_type", "in", [
        "policy_deny",
        "mcp_tool_deny",
        "request_denied",
        "tool_call_blocked",
        "llm_tool_call_blocked",
      ]),
      {
        window_secs: 300,
        threshold: 20,
        alert_type: "denial_spike",
        severity: "warning",
        title: "Spike in denials: {{occurrence_count}} in 5 minutes",
      },
    ),
  },
  {
    id: "device-silent",
    title: "Device silent > 15 min",
    description: "A device stops checking in. Fires on the first silence in a 15-minute window.",
    icon: WifiOff,
    rule: tplRule("Device silent", tplLeaf("event_type", "eq", "device_silent"), {
      window_secs: 900,
      threshold: 1,
      alert_type: "device_silent_custom",
      severity: "warning",
      title: "A device stopped checking in",
    }),
  },
  {
    id: "secret-pii",
    title: "Secret or PII detected",
    description: "A prompt or tool argument contained a secret or personal data.",
    icon: ScanEye,
    rule: tplRule(
      "Secret or PII detected",
      tplLeaf("event_type", "in", ["prompt_dlp_finding", "data_redacted", "arg_redaction"]),
      {
        window_secs: 300,
        threshold: 1,
        alert_type: "secret_or_pii_detected",
        severity: "critical",
        title: "Secret or personal data detected",
      },
    ),
  },
  {
    id: "unidentified-agent",
    title: "New unidentified agent",
    description: "An agent that isn't registered starts making calls.",
    icon: Ghost,
    rule: tplRule("New unidentified agent", tplLeaf("event_type", "eq", "shadow_detected"), {
      window_secs: 600,
      threshold: 1,
      alert_type: "unidentified_agent",
      severity: "warning",
      title: "Unidentified agent detected",
    }),
  },
  {
    id: "approval-timeouts",
    title: "Approval timeouts",
    description: "Requests blocked because nobody approved them in time — 3 or more in an hour.",
    icon: TimerOff,
    rule: tplRule(
      "Approval timeouts",
      {
        all_of: [
          tplLeaf("event_type", "eq", "llm_tool_call_blocked"),
          tplLeaf("detail.reason", "contains", "timed out"),
        ],
      },
      {
        window_secs: 3600,
        threshold: 3,
        alert_type: "approval_timeouts",
        severity: "warning",
        title: "{{occurrence_count}} approvals timed out",
      },
    ),
  },
]

function StarterTemplates({ base }: { base: string }) {
  return (
    <div
      data-testid="alert-rules-empty"
      className="flex flex-1 flex-col gap-5 rounded-md border border-border bg-card p-6 min-h-0"
    >
      <div className="flex flex-col gap-1">
        <h2 className="font-sans text-subhead font-semibold text-foreground">
          Start from a template
        </h2>
        <p className="max-w-2xl font-sans text-body text-fg-secondary">
          A rule watches this project&apos;s events and raises an alert when
          they match. Pick a starting point — it opens in the editor turned
          off, so you can adjust it and test it against past events first.
        </p>
      </div>

      <PermissionGate
        minRole="operator"
        fallback={
          <p className="font-sans text-body text-fg-secondary">
            Ask a project admin or operator to add alert rules.
          </p>
        }
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {STARTER_TEMPLATES.map((t) => {
            const Icon = t.icon
            return (
              <Link
                key={t.id}
                href={`${base}/alert-rules/new?draft=${encodeRuleDraft(t.rule)}`}
                data-testid={`rule-template-${t.id}`}
                className="group flex items-start gap-3 rounded-lg border border-border bg-background p-4 text-left transition-colors hover:border-primary/40 hover:bg-surface-2/60 focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
              >
                <span className="flex size-9 shrink-0 items-center justify-center rounded-md bg-surface-2 text-fg-secondary group-hover:text-primary">
                  <Icon className="size-5" strokeWidth={1.75} aria-hidden />
                </span>
                <span className="flex min-w-0 flex-col gap-0.5">
                  <span className="font-sans text-body font-medium text-foreground">
                    {t.title}
                  </span>
                  <span className="font-sans text-meta text-fg-secondary">
                    {t.description}
                  </span>
                </span>
              </Link>
            )
          })}
          <Link
            href={`${base}/alert-rules/new`}
            data-testid="empty-new-rule-btn"
            className="group flex items-center gap-3 rounded-lg border border-dashed border-border p-4 text-left transition-colors hover:border-primary/40 hover:bg-surface-2/60 focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
          >
            <span className="flex size-9 shrink-0 items-center justify-center rounded-md bg-surface-2 text-fg-secondary group-hover:text-primary">
              <Plus className="size-5" strokeWidth={1.75} aria-hidden />
            </span>
            <span className="flex min-w-0 flex-col gap-0.5">
              <span className="font-sans text-body font-medium text-foreground">
                Create your first rule
              </span>
              <span className="font-sans text-meta text-fg-secondary">
                Start from scratch in the rule editor.
              </span>
            </span>
          </Link>
        </div>
      </PermissionGate>

      <div className="flex items-center gap-2 border-t border-border pt-4 font-sans text-body text-fg-secondary">
        <ShieldCheck className="size-4 text-[color:var(--status-ok-fg)]" aria-hidden />
        <span>Built-in system alerts are already on.</span>
        <Link
          href={`${base}/alerts?source=system`}
          data-testid="builtin-alerts-link"
          className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline"
        >
          View
          <ArrowRight className="size-3.5" aria-hidden />
        </Link>
      </div>
    </div>
  )
}

/** A compact chip-group filter. */
function ChipGroup<T extends string>({
  label,
  value,
  options,
  onChange,
  testid,
}: {
  label: string
  value: T
  options: { v: T; l: string }[]
  onChange: (v: T) => void
  testid: string
}) {
  return (
    <div className="flex items-center gap-1" data-testid={testid}>
      <span className="text-eyebrow uppercase tracking-[0.04em] text-fg-tertiary">
        {label}
      </span>
      <div className="flex items-center gap-0.5 rounded-md border border-border bg-card p-0.5">
        {options.map((o) => (
          <button
            key={o.v}
            type="button"
            data-testid={`${testid}-${o.v}`}
            aria-pressed={value === o.v}
            onClick={() => onChange(o.v)}
            className={cn(
              "rounded px-2 py-0.5 text-eyebrow uppercase tracking-[0.04em] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
              value === o.v
                ? "bg-foreground/90 text-background"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {o.l}
          </button>
        ))}
      </div>
    </div>
  )
}

function AlertRulesInner() {
  const qc = useQueryClient()
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const { project } = useProjectContext()
  const base = useProjectBasePath()
  const [pendingDelete, setPendingDelete] = useState<AlertRule | null>(null)

  // ── URL-backed list state (read once on mount; URL is then driven by
  // a debounced effect — the canonical devices/audit pattern). Every
  // value is validated, never `as`-cast from the raw URL string. ──
  const sp = (k: string, d = "") => searchParams.get(k) ?? d
  const [search, setSearch] = useState(() => sp("q"))
  const [searchDebounced, setSearchDebounced] = useState(() => sp("q"))
  const [enabled, setEnabled] = useState<EnabledFilter>(() =>
    pick(sp("enabled", "all"), ENABLED_OPTS, "all"),
  )
  const [severity, setSeverity] = useState<SeverityFilter>(() =>
    pick(sp("severity", "all"), SEVERITY_OPTS, "all"),
  )
  const [plane, setPlane] = useState<PlaneFilter>(() =>
    pick(sp("plane", "all"), PLANE_OPTS, "all"),
  )
  const [fired, setFired] = useState<FiredFilter>(() =>
    pick(sp("fired", "all"), FIRED_OPTS, "all"),
  )
  const [managed, setManaged] = useState<ManagedFilter>(() =>
    pick(sp("managed", "all"), MANAGED_OPTS, "all"),
  )
  // Snap the (sort,dir) pair to one of the offered combinations so the
  // controlled <select> value can never be unrepresented.
  const initialSort = (() => {
    const v = `${sp("sort", "name")}:${sp("dir", "asc")}`
    return SORT_SELECT.some((o) => o.value === v) ? v : "name:asc"
  })()
  const [sortBy, setSortBy] = useState<SortBy>(
    () => initialSort.split(":")[0] as SortBy,
  )
  const [sortDir, setSortDir] = useState<SortDir>(
    () => initialSort.split(":")[1] as SortDir,
  )
  const [page, setPage] = useState(() => {
    const p = parseInt(sp("page", "1"), 10)
    return Number.isFinite(p) && p > 0 ? p : 1
  })
  const [pageSize, setPageSize] = useState(() => {
    const s = parseInt(sp("size", String(PAGE_SIZE_DEFAULT)), 10)
    return PAGE_SIZES.includes(s) ? s : PAGE_SIZE_DEFAULT
  })

  // Debounce the server search (300ms).
  useEffect(() => {
    const t = setTimeout(() => setSearchDebounced(search.trim()), 300)
    return () => clearTimeout(t)
  }, [search])

  // A filter/search/sort change resets to page 1 — but NOT on mount,
  // or a deep-linked `?page=3` would be wiped before the first fetch.
  const didMount = useRef(false)
  useEffect(() => {
    if (!didMount.current) {
      didMount.current = true
      return
    }
    setPage(1)
  }, [
    searchDebounced,
    enabled,
    severity,
    plane,
    fired,
    managed,
    sortBy,
    sortDir,
  ])

  // Sync URL (250ms, replace — no history spam).
  useEffect(() => {
    const t = setTimeout(() => {
      const p = new URLSearchParams()
      if (searchDebounced) p.set("q", searchDebounced)
      if (enabled !== "all") p.set("enabled", enabled)
      if (severity !== "all") p.set("severity", severity)
      if (plane !== "all") p.set("plane", plane)
      if (fired !== "all") p.set("fired", fired)
      if (managed !== "all") p.set("managed", managed)
      if (sortBy !== "name") p.set("sort", sortBy)
      if (sortDir !== "asc") p.set("dir", sortDir)
      if (page !== 1) p.set("page", String(page))
      if (pageSize !== PAGE_SIZE_DEFAULT) p.set("size", String(pageSize))
      const qs = p.toString()
      router.replace(qs ? `${pathname}?${qs}` : pathname, {
        scroll: false,
      })
    }, 250)
    return () => clearTimeout(t)
  }, [
    searchDebounced,
    enabled,
    severity,
    plane,
    fired,
    managed,
    sortBy,
    sortDir,
    page,
    pageSize,
    router,
    pathname,
  ])

  const queryParams = useMemo<AlertRulesListParams>(
    () => ({
      search: searchDebounced || undefined,
      enabled:
        enabled === "all" ? undefined : enabled === "on" ? true : false,
      severity: severity === "all" ? undefined : severity,
      plane: plane === "all" ? undefined : plane,
      fired: fired === "all" ? undefined : fired === "fired" ? true : false,
      sort_by: sortBy,
      sort_dir: sortDir,
      limit: pageSize,
      offset: (page - 1) * pageSize,
    }),
    [
      searchDebounced,
      enabled,
      severity,
      plane,
      fired,
      sortBy,
      sortDir,
      page,
      pageSize,
    ],
  )

  const { data, isLoading, isFetching, isError, error, refetch } = useQuery({
    queryKey: ["project", project.project_id, "alert-rules", queryParams],
    queryFn: () => api.alertRules.list(queryParams),
    placeholderData: keepPreviousData,
    staleTime: 20_000,
    refetchInterval: 30_000,
  })

  // Z29-FE — delete + upsert (toggle) now route through Revisions and
  // return a `ProposalOutcome` envelope. Surface the unified toast and
  // gate list invalidation on the applied-live path so a queued change
  // doesn't optimistically flip the row.
  const delMut = useMutation({
    mutationFn: (id: string) => api.alertRules.remove(id),
    onSuccess: (raw) => {
      handleProposalOutcome(raw, {
        wsId: project.workspace_id,
        pId: project.project_id,
        verbApplied: "Rule deleted",
        verbQueued: "Rule delete submitted for approval",
        onApplied: () => {
          // Only the list queries (key = ["project", <pid>, "alert-rules",
          // {params}]) — not the per-lane backtest / audit-timeline /
          // rule-alerts queries (key = ["project", <pid>, "alert-rules",
          // "<string>", …]), which a delete doesn't invalidate and which
          // are expensive to refetch.
          qc.invalidateQueries({
            predicate: (query) =>
              query.queryKey[0] === "project" &&
              query.queryKey[1] === project.project_id &&
              query.queryKey[2] === "alert-rules" &&
              typeof query.queryKey[3] === "object",
          })
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
    onSettled: () => setPendingDelete(null),
  })

  // Row enable/disable — no dedicated endpoint needed: upsert the rule
  // with `enabled` flipped (no concurrency token from the list, so no
  // 409 — a deliberate quick op). Re-fetches the list on success.
  const toggleMut = useMutation({
    mutationFn: (r: AlertRule) =>
      api.alertRules.upsert(r.rule_id, {
        ...toUpsert(r),
        enabled: !r.enabled,
      }),
    onSuccess: (raw, r) => {
      handleProposalOutcome(raw, {
        wsId: project.workspace_id,
        pId: project.project_id,
        verbApplied: r.enabled ? "Rule disabled" : "Rule enabled",
        verbQueued: "Rule toggle submitted for approval",
        onApplied: () => {
          qc.invalidateQueries({
            predicate: (query) =>
              query.queryKey[0] === "project" &&
              query.queryKey[1] === project.project_id &&
              query.queryKey[2] === "alert-rules" &&
              typeof query.queryKey[3] === "object",
          })
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const duplicateRule = useCallback(
    (r: AlertRule) => {
      const draft = { ...toUpsert(r), name: `${r.name} (copy)`, enabled: false }
      router.push(`${base}/alert-rules/new?draft=${encodeRuleDraft(draft)}`)
    },
    [router, base],
  )

  // The `managed` filter is client-only until the backend `is_system`
  // projection ships. We narrow the rows *after* the server returns the
  // page; the global summary tiles still reflect the unfiltered total so
  // operators see the real count.
  const rulesRaw = useMemo(() => data?.rules ?? [], [data])
  const rules = useMemo(() => {
    if (managed === "all") return rulesRaw
    if (managed === "system")
      return rulesRaw.filter((r) => r.is_system === true)
    // managed === "operator"
    return rulesRaw.filter((r) => r.is_system !== true)
  }, [rulesRaw, managed])
  const total = data?.total ?? rulesRaw.length

  // Prefer the server's GLOBAL summary; fall back to a page-local
  // compute only when the server omits it (legacy backend / test mocks).
  const stats = useMemo(() => {
    if (data?.summary) return data.summary
    const en = rules.filter((r) => r.enabled).length
    return {
      total: rules.length,
      enabled: en,
      disabled: rules.length - en,
      critical: rules.filter((r) => r.action.severity === "critical")
        .length,
      fired: rules.filter((r) => (r.firings?.count ?? 0) > 0).length,
      open: rules.reduce((a, r) => a + (r.firings?.open_count ?? 0), 0),
    }
  }, [data?.summary, rules])

  const filtersActive =
    searchDebounced !== "" ||
    enabled !== "all" ||
    severity !== "all" ||
    plane !== "all" ||
    fired !== "all" ||
    managed !== "all"

  const clearFilters = useCallback(() => {
    setSearch("")
    setEnabled("all")
    setSeverity("all")
    setPlane("all")
    setFired("all")
    setManaged("all")
  }, [])

  const trulyEmpty = !filtersActive && total === 0

  return (
    <div className="flex flex-1 flex-col gap-4 min-h-0">
      <PageHeader
        icon={ENTITY_ICONS.alert_rule}
        title="Alert rules"
        description="Custom rules that raise an alert when this project's events match. Simulate and backtest a rule before you turn it on."
        testId="alert-rules-header"
        primaryAction={
          <PermissionGate minRole="operator">
            <Button
              data-testid="new-rule-btn"
              nativeButton={false}
              render={<Link href={`${base}/alert-rules/new`} />}
            >
              <Plus className="size-4" />
              New rule
            </Button>
          </PermissionGate>
        }
      />

      {isLoading ? (
        <div className="flex-1 rounded-md border border-border bg-card p-4 space-y-2 min-h-0">
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : isError ? (
        <div className="flex-1 rounded-md border border-border bg-card overflow-hidden flex flex-col min-h-0">
          <ErrorState
            title="Failed to load alert rules"
            description={(error as Error)?.message ?? "Try refreshing."}
            onRetry={() => refetch()}
          />
        </div>
      ) : trulyEmpty ? (
        <StarterTemplates base={base} />
      ) : (
        <>
          <div data-testid="rule-stats" className="flex flex-wrap gap-3">
            <StatTile
              label="Total rules"
              value={stats.total}
              testid="stat-total"
            />
            <StatTile
              label="Enabled"
              value={stats.enabled}
              tone="ok"
              testid="stat-enabled"
            />
            <StatTile
              label="Disabled"
              value={stats.disabled}
              testid="stat-disabled"
            />
            <StatTile
              label="Critical"
              value={stats.critical}
              tone="danger"
              testid="stat-critical"
            />
            <StatTile
              label="Fired"
              value={stats.fired}
              tone="danger"
              testid="stat-fired"
            />
            <StatTile
              label="Open alerts"
              value={stats.open}
              tone="danger"
              testid="stat-open"
            />
          </div>

          {/* search + filters + sort */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-fg-tertiary" />
              <input
                type="text"
                role="searchbox"
                aria-label="Search rules by name"
                data-testid="rule-search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search rules by name…"
                className="h-8 w-64 rounded-md border border-border bg-card pl-8 pr-7 text-sm outline-none focus:border-foreground/30"
              />
              {search && (
                <button
                  type="button"
                  aria-label="clear search"
                  data-testid="rule-search-clear"
                  onClick={() => setSearch("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  <X className="size-3.5" />
                </button>
              )}
            </div>
            <ChipGroup
              label="status"
              value={enabled}
              onChange={setEnabled}
              testid="rule-filter-enabled"
              options={[
                { v: "all", l: "all" },
                { v: "on", l: "on" },
                { v: "off", l: "off" },
              ]}
            />
            <ChipGroup
              label="sev"
              value={severity}
              onChange={setSeverity}
              testid="rule-filter-severity"
              options={[
                { v: "all", l: "all" },
                { v: "critical", l: "crit" },
                { v: "warning", l: "warn" },
                { v: "info", l: "info" },
              ]}
            />
            <ChipGroup
              label="plane"
              value={plane}
              onChange={setPlane}
              testid="rule-filter-plane"
              options={[
                { v: "all", l: "all" },
                { v: "auto", l: "auto" },
                { v: "streaming", l: "stream" },
                { v: "scheduled", l: "sched" },
              ]}
            />
            <ChipGroup
              label="fired"
              value={fired}
              onChange={setFired}
              testid="rule-filter-fired"
              options={[
                { v: "all", l: "all" },
                { v: "fired", l: "fired" },
                { v: "never", l: "never" },
              ]}
            />
            <ChipGroup
              label="managed"
              value={managed}
              onChange={setManaged}
              testid="alert-rules-managed-filter"
              options={[
                { v: "all", l: "all" },
                { v: "operator", l: "operator" },
                { v: "system", l: "system" },
              ]}
            />
            <div className="flex items-center gap-1">
              <label
                htmlFor="rule-sort-select"
                className="text-eyebrow uppercase tracking-[0.04em] text-fg-tertiary"
              >
                sort
              </label>
              <select
                id="rule-sort-select"
                data-testid="rule-sort"
                value={`${sortBy}:${sortDir}`}
                onChange={(e) => {
                  const [b, d] = e.target.value.split(":")
                  setSortBy(b as SortBy)
                  setSortDir(d as SortDir)
                }}
                className="h-7 rounded-md border border-border bg-card px-1.5 text-eyebrow uppercase tracking-[0.04em] outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {SORT_SELECT.map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
            </div>
            {filtersActive && (
              <button
                type="button"
                data-testid="rule-clear-filters"
                onClick={clearFilters}
                className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground hover:text-foreground"
              >
                clear
              </button>
            )}
          </div>

          <div className="grid flex-1 min-h-0 grid-cols-1 gap-5 xl:grid-cols-[1.55fr_1fr]">
            <div className="flex min-h-[26rem] flex-col">
              <DetectionPressureField rules={rules} wsId={project.workspace_id} pId={project.project_id} />
            </div>

            <div className="flex min-h-0 flex-col overflow-hidden rounded-md border border-border bg-card">
              <div className="flex-1 overflow-auto min-h-0">
                {rules.length === 0 ? (
                  <div
                    data-testid="rule-no-match"
                    className="flex h-full flex-col items-center justify-center gap-2 p-10 text-center"
                  >
                    <SlidersHorizontal className="size-7 text-fg-tertiary" />
                    <p className="text-sm text-muted-foreground">
                      No rules match these filters.
                    </p>
                    <button
                      type="button"
                      onClick={clearFilters}
                      className="font-sans text-meta font-medium text-primary underline-offset-4 hover:underline"
                    >
                      Clear filters
                    </button>
                  </div>
                ) : (
                  <table
                    className="w-full text-sm"
                    data-testid="alert-rules-table"
                  >
                    <thead className="sticky top-0 bg-card/95 backdrop-blur border-b border-border">
                      <tr className="text-left text-eyebrow uppercase tracking-[0.04em] text-fg-secondary">
                        <th className="pl-3 pr-2 py-2 font-medium">Name</th>
                        <th className="px-3 py-2 font-medium">Status</th>
                        <th className="px-3 py-2 font-medium">Metric</th>
                        <th className="px-3 py-2 font-medium hidden xl:table-cell">
                          Window / Threshold
                        </th>
                        <th className="px-3 py-2 font-medium">Triggered</th>
                        <th className="px-3 py-2 font-medium text-right">
                          Actions
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {rules.map((rule) => (
                        <tr
                          key={rule.rule_id}
                          data-testid={`rule-row-${rule.rule_id}`}
                          className="border-b border-border/30 hover:bg-muted/15"
                        >
                          <td className="pl-3 pr-2 py-2.5">
                            <div className="flex items-center gap-1.5">
                              <Link
                                href={`${base}/alert-rules/${encodeURIComponent(rule.rule_id)}`}
                                className="font-medium text-foreground hover:underline"
                                data-testid={`rule-link-${rule.rule_id}`}
                              >
                                {rule.name}
                              </Link>
                              {rule.is_system === true && (
                                <Badge
                                  variant="outline"
                                  data-testid="alert-rules-row-system-badge"
                                  title="Managed by Lupid — disable instead of deleting"
                                  className="font-mono text-meta "
                                >
                                  System
                                </Badge>
                              )}
                            </div>
                            <div className="text-eyebrow font-mono text-fg-tertiary">
                              {rule.action.alert_type}
                            </div>
                          </td>
                          <td className="px-3 py-2.5">
                            <span
                              className={cn(
                                "inline-flex items-center px-1.5 py-0.5 rounded-sm text-eyebrow uppercase tracking-[0.04em]",
                                rule.enabled
                                  ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                  : "bg-muted text-muted-foreground",
                              )}
                            >
                              {rule.enabled ? "enabled" : "disabled"}
                            </span>{" "}
                            <span
                              className={cn(
                                "inline-flex items-center px-1.5 py-0.5 rounded-sm text-eyebrow uppercase tracking-[0.04em]",
                                SEV_CLS[rule.action.severity] ??
                                  "bg-muted text-muted-foreground",
                              )}
                            >
                              {rule.action.severity}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-meta">
                            {rule.metric}
                            {rule.metric_arg
                              ? ` (${rule.metric_arg})`
                              : ""}
                          </td>
                          <td className="px-3 py-2.5 font-mono text-meta hidden xl:table-cell tabular-nums">
                            {rule.window_secs}s / ≥{rule.threshold}
                          </td>
                          <td className="px-3 py-2.5">
                            <Link
                              href={`${base}/alerts?rule=${encodeURIComponent(rule.rule_id)}`}
                              data-testid={`rule-triggered-${rule.rule_id}`}
                              className="inline-flex items-center hover:underline"
                              title={
                                (rule.firings?.count ?? 0) > 0
                                  ? `Fired ${rule.firings?.count}× · ${rule.firings?.open_count ?? 0} open — view alerts`
                                  : "This rule has not produced an alert yet"
                              }
                            >
                              {(rule.firings?.count ?? 0) > 0 ? (
                                <span
                                  className={cn(
                                    "font-mono text-meta tabular-nums",
                                    (rule.firings?.open_count ?? 0) > 0
                                      ? "text-rose-700 dark:text-rose-400 font-semibold"
                                      : "text-fg-secondary",
                                  )}
                                >
                                  × {rule.firings?.count} ·{" "}
                                  {fmtRelative(rule.firings?.last_fired_at)}
                                </span>
                              ) : (
                                <span className="text-meta text-fg-tertiary">
                                  Never
                                </span>
                              )}
                            </Link>
                          </td>
                          <td className="px-3 py-2.5 text-right">
                            <PermissionGate minRole="operator">
                              <div className="flex items-center justify-end gap-0.5">
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon"
                                  aria-label={`${
                                    rule.enabled ? "disable" : "enable"
                                  } ${rule.name}`}
                                  title={
                                    rule.enabled
                                      ? "Disable rule"
                                      : "Enable rule"
                                  }
                                  data-testid={`rule-toggle-${rule.rule_id}`}
                                  disabled={
                                    toggleMut.isPending &&
                                    toggleMut.variables?.rule_id ===
                                      rule.rule_id
                                  }
                                  onClick={() => toggleMut.mutate(rule)}
                                >
                                  {toggleMut.isPending &&
                                  toggleMut.variables?.rule_id ===
                                    rule.rule_id ? (
                                    <Loader2 className="size-4 animate-spin" />
                                  ) : rule.enabled ? (
                                    <Power className="size-4 text-emerald-600 dark:text-emerald-400" />
                                  ) : (
                                    <PowerOff className="size-4 text-muted-foreground" />
                                  )}
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon"
                                  aria-label={`duplicate ${rule.name}`}
                                  title="Duplicate rule"
                                  data-testid={`rule-duplicate-${rule.rule_id}`}
                                  onClick={() => duplicateRule(rule)}
                                >
                                  <Copy className="size-4" />
                                </Button>
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon"
                                  aria-label={`delete ${rule.name}`}
                                  title={
                                    rule.is_system === true
                                      ? "System rule — disable instead of deleting"
                                      : "Delete rule"
                                  }
                                  data-testid={`rule-delete-${rule.rule_id}`}
                                  disabled={rule.is_system === true}
                                  onClick={() => setPendingDelete(rule)}
                                >
                                  <Trash2 className="size-4" />
                                </Button>
                              </div>
                            </PermissionGate>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <div className="shrink-0 border-t border-border px-3 py-1.5">
                <Pagination
                  page={page}
                  pageSize={pageSize}
                  totalItems={total}
                  onPageChange={setPage}
                  onPageSizeChange={(s) => {
                    setPageSize(s)
                    setPage(1)
                  }}
                  labelSingular="rule"
                  labelPlural="rules"
                  isLoading={isFetching}
                />
              </div>
            </div>
          </div>
        </>
      )}

      <AlertDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
      >
        <AlertDialogContent data-testid="delete-rule-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this rule?</AlertDialogTitle>
            <AlertDialogDescription>
              {pendingDelete?.name} will stop evaluating immediately. This
              cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              data-testid="confirm-delete-rule"
              onClick={() =>
                pendingDelete && delMut.mutate(pendingDelete.rule_id)
              }
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function AlertRulesGate() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically.
  return <AlertRulesInner />
}

export default function AlertRulesPage() {
  return (
    <Suspense
      fallback={
        <div className="flex flex-1 flex-col gap-4 min-h-0">
          <Skeleton className="h-16 w-72" />
          <Skeleton className="h-24 w-full" />
          <Skeleton className="flex-1 w-full" />
        </div>
      }
    >
      <AlertRulesGate />
    </Suspense>
  )
}
