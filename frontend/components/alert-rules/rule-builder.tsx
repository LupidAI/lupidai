"use client"

/**
 * Alert-rule (detection-rule) editor.
 *
 * A schema-driven, plain-language builder: a live English summary at the
 * top, a recursive AND/OR/NOT condition-group tree, type-aware value
 * editors (enum dropdowns, multi-select chips, numeric/regex inputs),
 * inline help on every control, progressive disclosure of advanced
 * settings, and one-click starter templates (create screen only). An
 * advanced toggle still swaps in a raw-JSON editor (Zod-validated on
 * both paths). The DSL catalog is fetched once from
 * `GET /alert-rules/schema` (TanStack Query, long staleTime) — no
 * hard-coded field/event/op lists in the FE.
 *
 * Server state is React Query only. Every interactive element carries a
 * `data-testid` (Playwright relies on testids, not text).
 */

import { useCallback, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { toast } from "sonner"
import { useProjectBasePath } from "@/lib/project-path"
import {
  Plus,
  Trash2,
  FlaskConical,
  Save,
  Loader2,
  FolderPlus,
  Sparkles,
  Braces,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Switch } from "@/components/ui/switch"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Badge } from "@/components/ui/badge"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import {
  resolvePlaneClient,
  humanInterval,
} from "@/lib/alert-rules-insights"
import {
  ACTION_SEVERITIES,
  analyzeTree,
  buildRuleSummary,
  isNumericOp,
  newCondition,
  newGroup,
  parseRawRule,
  predicateToTree,
  treeToPredicate,
  RULE_TEMPLATES,
  sampleEventFromRule,
  upsertRuleSchema,
  type ConditionNode,
  type GroupNode,
  type RuleTreeNode,
  type SemanticIssue,
  type SummaryCatalog,
} from "@/lib/alert-rule-dsl"
import type {
  AlertRuleMetric,
  AlertRulePlane,
  AlertRuleSchema,
  AlertRuleSchemaDetailKey,
  AlertSeverity,
  UpsertAlertRuleRequest,
} from "@/lib/types"
import { RuleBacktestPanel } from "./rule-backtest-panel"
import { RuleFiringsPanel } from "./rule-firings-panel"
import { RuleLogMatchPreview } from "./rule-log-match-preview"
import {
  ChipMultiSelect,
  Disclosure,
  FieldCombobox,
  FieldLabel,
  SearchableSelect,
  SummaryText,
} from "./rule-builder-controls"

/** Aggregated result of fanning a batch through the single-event /test. */
interface SimSummary {
  matched: number
  total: number
  would_fire: boolean
}

/** One validation issue surfaced to the operator (show them all). */
interface RuleIssue {
  path: string
  message: string
}

interface Props {
  /** "new" for create; an existing rule_id for edit. */
  ruleId: string
  /** Scope captures for the project-scoped alerts fan-out inside
   *  `RuleFiringsPanel`. */
  wsId: string
  pId: string
  /** Existing rule (edit) or a draft prefill (create-from-alert). */
  initial?: Partial<UpsertAlertRuleRequest>
  /** True when editing a persisted rule (enables the backtest panel). */
  isEdit: boolean
  /**
   * Fields the operator must NOT mutate (e.g. when editing a managed
   * system rule). The corresponding inputs render `disabled`; the
   * enable/disable Switch + Save button stay live so operators can still
   * toggle a system rule on/off.
   *  - "name"      → disables the rule-name Input
   *  - "predicate" → disables the entire condition-tree (every field /
   *                  op / value Input, both combinator pickers, the
   *                  "NOT" switch, the "Add condition" / "Add group" /
   *                  remove buttons, and the raw-JSON Textarea in
   *                  advanced mode).
   */
  readOnlyFields?: ("name" | "predicate")[]
}

const TOKENS = [
  "{{tenant_id}}",
  "{{agent_id}}",
  "{{occurrence_count}}",
  "{{tool}}",
  "{{rule_id}}",
  "{{rule_name}}",
]

/** Render a template string with sample values for the live preview. */
function previewTemplate(tpl: string): string {
  return tpl
    .replace(/\{\{tenant_id\}\}/g, "tnt_acme")
    .replace(/\{\{agent_id\}\}/g, "agent-42")
    .replace(/\{\{occurrence_count\}\}/g, "7")
    .replace(/\{\{tool\}\}/g, "bash")
    .replace(/\{\{rule_id\}\}/g, "rule-abc")
    .replace(/\{\{rule_name\}\}/g, "Tool deny spike")
}

function listOp(op: string): boolean {
  return op === "in" || op === "not_in"
}

export function RuleBuilder({
  ruleId,
  wsId,
  pId,
  initial,
  isEdit,
  readOnlyFields,
}: Props) {
  const router = useRouter()
  const base = useProjectBasePath()
  const qc = useQueryClient()
  const nameReadOnly = readOnlyFields?.includes("name") ?? false
  const predicateReadOnly = readOnlyFields?.includes("predicate") ?? false

  // ── Schema-driven catalog (single source of truth for every picker) ──
  const { data: schema } = useQuery<AlertRuleSchema>({
    queryKey: ["alert-rule-schema"],
    queryFn: () => api.alertRules.schema(),
    staleTime: 60 * 60 * 1000, // process-static on the backend
    gcTime: 2 * 60 * 60 * 1000,
  })

  const summaryCatalog = useMemo<SummaryCatalog>(() => {
    if (!schema) return {}
    return {
      ops: Object.fromEntries(schema.ops.map((o) => [o.value, o.label])),
      fields: Object.fromEntries(
        schema.fields.map((f) => [f.name, f.label]),
      ),
      metrics: Object.fromEntries(
        schema.metrics.map((m) => [m.value, m.label]),
      ),
    }
  }, [schema])

  const fieldByName = useMemo(
    () => new Map((schema?.fields ?? []).map((f) => [f.name, f])),
    [schema],
  )

  // Base UI's <SelectValue> renders the raw `value` (e.g. `all_of`,
  // `gt`, `count`) unless the <Select.Root> is given an `items` map to
  // resolve value→label. shadcn/Radix derived this from the rendered
  // <SelectItem> automatically; Base UI does not. These maps de-jargon
  // every closed-set picker (raw `all_of` showing instead of "ALL").
  // The wire value is untouched — only the *display* humanises;
  // treeToPredicate still emits `{all_of}`/`{gt}`.
  const COMBINATOR_ITEMS = useMemo<Record<string, string>>(
    () => ({ all_of: "ALL", any_of: "ANY" }),
    [],
  )
  const opItems = useMemo<Record<string, string>>(
    () =>
      Object.fromEntries((schema?.ops ?? []).map((o) => [o.value, o.label])),
    [schema],
  )
  const metricItems = useMemo<Record<string, string>>(
    () =>
      Object.fromEntries(
        (schema?.metrics ?? []).map((m) => [m.value, m.label]),
      ),
    [schema],
  )
  const planeItems = useMemo<Record<string, string>>(
    () =>
      Object.fromEntries(
        (schema?.planes ?? []).map((p) => [p.value, p.label]),
      ),
    [schema],
  )
  const severityItems = useMemo<Record<string, string>>(
    () => Object.fromEntries(ACTION_SEVERITIES.map((s) => [s, s])),
    [],
  )
  const windowUnitItems = useMemo<Record<string, string>>(
    () => ({ minutes: "Minutes", hours: "Hours" }),
    [],
  )

  const initialTree = useMemo<GroupNode>(
    () =>
      initial?.match_predicate
        ? predicateToTree(initial.match_predicate)
        : newGroup("all_of", [newCondition()]),
    [initial],
  )

  const [advanced, setAdvanced] = useState<boolean>(false)
  const [name, setName] = useState<string>(initial?.name ?? "")
  const [enabled, setEnabled] = useState<boolean>(initial?.enabled ?? false)
  const [tree, setTree] = useState<GroupNode>(initialTree)
  const [metric, setMetric] = useState<AlertRuleMetric>(
    initial?.metric ?? "count",
  )
  const [metricArg, setMetricArg] = useState<string>(
    initial?.metric_arg ?? "",
  )
  const [groupBy, setGroupBy] = useState<string>(initial?.group_by ?? "")
  const [windowSecs, setWindowSecs] = useState<number>(
    initial?.window_secs ?? 3600,
  )
  const [threshold, setThreshold] = useState<number>(
    initial?.threshold ?? 5,
  )
  const [plane, setPlane] = useState<AlertRulePlane>(initial?.plane ?? "auto")
  const [scheduleSecs, setScheduleSecs] = useState<number>(
    initial?.schedule_secs ?? 300,
  )
  const [alertType, setAlertType] = useState<string>(
    initial?.action?.alert_type ?? "custom_rule",
  )
  const [actionSeverity, setActionSeverity] = useState<AlertSeverity>(
    initial?.action?.severity ?? "warning",
  )
  const [titleTemplate, setTitleTemplate] = useState<string>(
    initial?.action?.title_template ?? "{{rule_name}} fired",
  )
  const [dedupTemplate, setDedupTemplate] = useState<string>(
    initial?.action?.dedup_key_template ?? "{{tenant_id}}:{{rule_id}}",
  )
  const [suppressSystem, setSuppressSystem] = useState<boolean>(
    initial?.action?.suppress_system ?? false,
  )

  const [rawJson, setRawJson] = useState<string>(() =>
    JSON.stringify(
      {
        name: initial?.name ?? "",
        enabled: initial?.enabled ?? false,
        match_predicate: initial?.match_predicate ?? {
          leaf: { field: "event_type", op: "eq", value: "" },
        },
        metric: initial?.metric ?? "count",
        metric_arg: initial?.metric_arg ?? null,
        group_by: initial?.group_by ?? null,
        window_secs: initial?.window_secs ?? 3600,
        threshold: initial?.threshold ?? 5,
        plane: initial?.plane ?? "auto",
        schedule_secs: initial?.schedule_secs ?? null,
        action: initial?.action ?? {
          alert_type: "custom_rule",
          severity: "warning",
          title_template: "{{rule_name}} fired",
          dedup_key_template: "{{tenant_id}}:{{rule_id}}",
          suppress_system: false,
        },
      },
      null,
      2,
    ),
  )

  const [simResult, setSimResult] = useState<SimSummary | null>(null)
  const [simEvents, setSimEvents] = useState<string>("")
  const [saveIssues, setSaveIssues] = useState<RuleIssue[]>([])

  // Window friendly units: store seconds, edit as a number + unit.
  const windowUnit: "minutes" | "hours" =
    windowSecs % 3600 === 0 && windowSecs >= 3600 ? "hours" : "minutes"
  const windowAmount =
    windowUnit === "hours" ? windowSecs / 3600 : Math.round(windowSecs / 60)
  const setWindow = (amount: number, unit: "minutes" | "hours") => {
    const secs = unit === "hours" ? amount * 3600 : amount * 60
    setWindowSecs(Math.max(60, Math.min(86_400, Math.round(secs))))
  }

  const metricMeta = schema?.metrics.find((m) => m.value === metric)
  const metricNeedsArg = metricMeta?.needs_arg ?? false

  // Inline per-condition validation: an `event_type eq/in` value must be
  // a known schema event type (no save-time 422 surprise).
  const conditionError = useCallback(
    (n: ConditionNode): string | null => {
      if (!schema) return null
      if (n.field !== "event_type") return null
      if (n.op === "eq" || n.op === "neq") {
        if (n.value.trim() === "") return null
        return schema.event_types.includes(n.value.trim())
          ? null
          : `Unknown event type “${n.value.trim()}”`
      }
      if (n.op === "in" || n.op === "not_in") {
        const bad = n.value
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0)
          .filter((v) => !schema.event_types.includes(v))
        return bad.length > 0 ? `Unknown event type(s): ${bad.join(", ")}` : null
      }
      return null
    },
    [schema],
  )

  // Client-side semantic guards mirroring the backend validator
  // (contradictory event_type eq, empty group, empty/invalid value).
  // Indexed by node id so each row/group can render its own inline hint.
  const semanticByNode = useMemo<Map<string, SemanticIssue[]>>(() => {
    if (advanced) return new Map()
    const m = new Map<string, SemanticIssue[]>()
    for (const iss of analyzeTree(tree)) {
      const arr = m.get(iss.nodeId) ?? []
      arr.push(iss)
      m.set(iss.nodeId, arr)
    }
    return m
  }, [advanced, tree])

  // Event-aware detail-key catalog. For a condition, resolve the event
  // type(s) in scope: a same-group `event_type eq <value>` (or an
  // `in [...]`) leaf surfaces that type's curated `detail.<path>` keys
  // as first-class, grouped suggestions in the field combobox.
  const detailKeysFor = useCallback(
    (group: GroupNode): AlertRuleSchemaDetailKey[] => {
      const dk = schema?.detail_keys
      if (!dk) return []
      const evTypes = new Set<string>()
      for (const c of group.children) {
        if (c.kind !== "condition" || c.field !== "event_type") continue
        if (c.op === "eq") {
          const v = c.value.trim()
          if (v !== "") evTypes.add(v)
        } else if (c.op === "in") {
          c.value
            .split(",")
            .map((s) => s.trim())
            .filter((s) => s.length > 0)
            .forEach((v) => evTypes.add(v))
        }
      }
      const seen = new Set<string>()
      const out: AlertRuleSchemaDetailKey[] = []
      for (const et of evTypes) {
        for (const k of dk[et] ?? []) {
          if (seen.has(k.path)) continue
          seen.add(k.path)
          out.push(k)
        }
      }
      return out
    },
    [schema],
  )

  // ── Recursive tree mutation helpers (immutable, id-keyed) ────────────
  const updateNode = useCallback(
    (id: string, fn: (n: RuleTreeNode) => RuleTreeNode) => {
      const walk = (n: RuleTreeNode): RuleTreeNode => {
        if (n.id === id) return fn(n)
        if (n.kind === "group") {
          return { ...n, children: n.children.map(walk) }
        }
        return n
      }
      setTree((prev) => walk(prev) as GroupNode)
    },
    [],
  )

  const removeNode = useCallback((id: string) => {
    const walk = (g: GroupNode): GroupNode => ({
      ...g,
      children: g.children
        .filter((c) => c.id !== id)
        .map((c) => (c.kind === "group" ? walk(c) : c)),
    })
    setTree((prev) => walk(prev))
  }, [])

  const addToGroup = useCallback(
    (groupId: string, child: RuleTreeNode) => {
      updateNode(groupId, (n) =>
        n.kind === "group" ? { ...n, children: [...n.children, child] } : n,
      )
    },
    [updateNode],
  )

  const buildRequest = useCallback(():
    | { ok: true; value: UpsertAlertRuleRequest }
    | { ok: false; error: string; issues: RuleIssue[] } => {
    if (advanced) {
      const raw = parseRawRule(rawJson)
      if (raw.ok) return raw
      return {
        ok: false,
        error: raw.error,
        issues: [{ path: "(raw json)", message: raw.error }],
      }
    }
    const candidate: UpsertAlertRuleRequest = {
      name,
      enabled,
      match_predicate: treeToPredicate(tree),
      metric,
      metric_arg:
        metricNeedsArg && metricArg.trim() !== "" ? metricArg.trim() : null,
      group_by: groupBy.trim() === "" ? null : groupBy.trim(),
      window_secs: windowSecs,
      threshold,
      plane,
      schedule_secs: plane === "scheduled" ? scheduleSecs : null,
      action: {
        alert_type: alertType,
        severity: actionSeverity,
        title_template: titleTemplate,
        dedup_key_template: dedupTemplate,
        suppress_system: suppressSystem,
      },
    }
    const parsed = upsertRuleSchema.safeParse(candidate)
    if (!parsed.success) {
      const issues: RuleIssue[] = parsed.error.issues.map((iss) => ({
        path: iss.path.join(".") || "(root)",
        message: iss.message,
      }))
      const first = issues[0]
      return {
        ok: false,
        error: first ? `${first.path}: ${first.message}` : "invalid rule",
        issues,
      }
    }
    return { ok: true, value: parsed.data as UpsertAlertRuleRequest }
  }, [
    advanced,
    rawJson,
    name,
    enabled,
    tree,
    metric,
    metricArg,
    metricNeedsArg,
    groupBy,
    windowSecs,
    threshold,
    plane,
    scheduleSecs,
    alertType,
    actionSeverity,
    titleTemplate,
    dedupTemplate,
    suppressSystem,
  ])

  const previewDraft = useMemo<UpsertAlertRuleRequest | null>(() => {
    const req = buildRequest()
    return req.ok ? req.value : null
  }, [buildRequest])

  // The live plain-language summary. Driven by the structured state even
  // in advanced mode (falls back to the parsed raw JSON when valid).
  const summaryText = useMemo<string>(() => {
    if (advanced) {
      const raw = parseRawRule(rawJson)
      if (!raw.ok) return "Editing raw JSON — fix it to see the summary."
      return buildRuleSummary(
        {
          severity: raw.value.action.severity,
          metric: raw.value.metric,
          metric_arg: raw.value.metric_arg,
          threshold: raw.value.threshold,
          window_secs: raw.value.window_secs,
          group_by: raw.value.group_by,
          match_predicate: raw.value.match_predicate,
        },
        summaryCatalog,
      )
    }
    return buildRuleSummary(
      {
        severity: actionSeverity,
        metric,
        metric_arg: metricNeedsArg ? metricArg : null,
        threshold,
        window_secs: windowSecs,
        group_by: groupBy,
        match_predicate: treeToPredicate(tree),
      },
      summaryCatalog,
    )
  }, [
    advanced,
    rawJson,
    actionSeverity,
    metric,
    metricArg,
    metricNeedsArg,
    threshold,
    windowSecs,
    groupBy,
    tree,
    summaryCatalog,
  ])

  // `plane: auto` silently demotes to scheduled (polled) for window > 1h
  // or a group_by; show the operator, LIVE, whether this rule is
  // real-time or polled (and how often).
  const planeInfo = useMemo(
    () =>
      resolvePlaneClient({
        plane,
        window_secs: windowSecs,
        group_by: groupBy,
        schedule_secs: scheduleSecs,
      }),
    [plane, windowSecs, groupBy, scheduleSecs],
  )

  const saveMut = useMutation({
    mutationFn: (body: UpsertAlertRuleRequest) => {
      const id =
        ruleId === "new"
          ? (globalThis.crypto?.randomUUID?.() ??
            `rule-${Date.now().toString(36)}`)
          : ruleId
      // On edit, echo the loaded `updated_at` so the server can 409 if
      // the rule was changed by someone else since we opened it.
      const finalBody: UpsertAlertRuleRequest =
        isEdit && initial?.expected_updated_at
          ? { ...body, expected_updated_at: initial.expected_updated_at }
          : body
      return api.alertRules.upsert(id, finalBody)
    },
    onSuccess: (raw) => {
      // Z29-FE — alert-rule upsert now routes through Revisions and
      // returns a `ProposalOutcome` envelope. Only navigate away + flush
      // cache on the applied-live path so a queued change leaves the
      // operator on the editor rather than dumping them on a list that
      // doesn't yet reflect their work.
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: "Alert rule saved",
        verbQueued: "Alert rule change submitted for approval",
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["alert-rules"] })
          router.push(`${base}/alert-rules`)
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const simMut = useMutation({
    mutationFn: async (): Promise<SimSummary> => {
      const req = buildRequest()
      if (!req.ok) throw new Error(req.error)
      let events: Array<Record<string, unknown>>
      if (simEvents.trim() === "") {
        events = [
          sampleEventFromRule({ match_predicate: req.value.match_predicate }),
        ]
      } else {
        let parsed: unknown
        try {
          parsed = JSON.parse(simEvents)
        } catch (e) {
          throw new Error(
            "Simulator events must be a valid JSON array: " +
              (e as Error).message,
          )
        }
        if (!Array.isArray(parsed)) {
          throw new Error("Simulator events must be a JSON array")
        }
        events = parsed as Array<Record<string, unknown>>
      }
      const outcomes = await Promise.all(
        events.map((event) =>
          api.alertRules
            .test({ rule: req.value, event })
            .then((r) => r.would_fire),
        ),
      )
      const matched = outcomes.filter(Boolean).length
      return { matched, total: events.length, would_fire: matched > 0 }
    },
    onSuccess: (res) => setSimResult(res),
    onError: (e: Error) => {
      setSimResult(null)
      toast.error(e.message)
    },
  })

  const onSave = () => {
    const req = buildRequest()
    if (!req.ok) {
      setSaveIssues(req.issues)
      toast.error(
        req.issues.length > 1
          ? `${req.issues.length} validation issues — see the list below`
          : req.error,
      )
      return
    }
    setSaveIssues([])
    saveMut.mutate(req.value)
  }

  const applyDraft = useCallback(
    (d: UpsertAlertRuleRequest) => {
      setName(d.name)
      setEnabled(d.enabled)
      setTree(predicateToTree(d.match_predicate))
      setMetric(d.metric)
      setMetricArg(d.metric_arg ?? "")
      setGroupBy(d.group_by ?? "")
      setWindowSecs(d.window_secs)
      setThreshold(d.threshold)
      setPlane(d.plane)
      setScheduleSecs(d.schedule_secs ?? 300)
      setAlertType(d.action.alert_type)
      setActionSeverity(d.action.severity)
      setTitleTemplate(d.action.title_template)
      setDedupTemplate(d.action.dedup_key_template)
      setSuppressSystem(d.action.suppress_system)
      setAdvanced(false)
    },
    [],
  )

  // Advanced (raw JSON) toggle — lossless both ways. predicateToTree now
  // round-trips ANY nesting, so structured mode is never forced.
  const onToggleAdvanced = (next: boolean) => {
    if (next) {
      const candidate: UpsertAlertRuleRequest = {
        name,
        enabled,
        match_predicate: treeToPredicate(tree),
        metric,
        metric_arg:
          metricNeedsArg && metricArg.trim() !== "" ? metricArg.trim() : null,
        group_by: groupBy.trim() === "" ? null : groupBy.trim(),
        window_secs: windowSecs,
        threshold,
        plane,
        schedule_secs: plane === "scheduled" ? scheduleSecs : null,
        action: {
          alert_type: alertType,
          severity: actionSeverity,
          title_template: titleTemplate,
          dedup_key_template: dedupTemplate,
          suppress_system: suppressSystem,
        },
      }
      setRawJson(JSON.stringify(candidate, null, 2))
      setAdvanced(true)
      return
    }
    const parsed = parseRawRule(rawJson)
    if (!parsed.ok) {
      toast.error(`Cannot switch to form view — ${parsed.error}`)
      return
    }
    applyDraft(parsed.value)
  }

  // ── Recursive tree renderer ──────────────────────────────────────────
  const renderCondition = (
    node: ConditionNode,
    parent: GroupNode,
    index: string,
  ) => {
    const fieldMeta = fieldByName.get(node.field)
    // A detail.<path> field with a known type from the event-aware
    // catalog drives the value widget too (number → numeric input).
    const detailKey = node.field.startsWith("detail.")
      ? detailKeysFor(parent).find((k) => k.path === node.field)
      : undefined
    const numericOp = isNumericOp(node.op)
    const isEnum = !numericOp && fieldMeta?.type === "enum"
    const enumValues =
      node.field === "event_type"
        ? (schema?.event_types ?? [])
        : (fieldMeta?.enum_values ?? [])
    // Numeric op OR a number-typed field/detail-key → numeric editor.
    const isNumber =
      numericOp ||
      fieldMeta?.type === "number" ||
      detailKey?.type === "number"
    const isList = !numericOp && listOp(node.op)
    const err = conditionError(node)
    // Inline numeric validation: a numeric op needs a finite number.
    const numErr =
      numericOp && node.value.trim() !== "" && Number.isNaN(Number(node.value))
        ? "Enter a finite number (e.g. 0.8)"
        : null
    const chips = node.value
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
    const issues = semanticByNode.get(node.id) ?? []

    return (
      <div
        key={node.id}
        className="flex flex-col gap-1"
        data-testid={`predicate-row-${index}`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <FieldCombobox
            value={node.field}
            onChange={(v) =>
              updateNode(node.id, (n) =>
                n.kind === "condition" ? { ...n, field: v } : n,
              )
            }
            fields={schema?.fields ?? []}
            detailKeys={detailKeysFor(parent)}
            index={index}
            disabled={predicateReadOnly}
          />
          <Select
            items={opItems}
            value={node.op}
            disabled={predicateReadOnly}
            onValueChange={(v) =>
              updateNode(node.id, (n) =>
                n.kind === "condition"
                  ? { ...n, op: (v as ConditionNode["op"]) ?? "eq" }
                  : n,
              )
            }
          >
            <SelectTrigger
              className="h-9 w-[150px]"
              data-testid={`predicate-op-${index}`}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(schema?.ops ?? []).map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {isList ? (
            <ChipMultiSelect
              values={chips}
              onChange={(vals) =>
                updateNode(node.id, (n) =>
                  n.kind === "condition"
                    ? { ...n, value: vals.join(", ") }
                    : n,
                )
              }
              options={isEnum ? enumValues : undefined}
              numeric={isNumber}
              index={index}
              disabled={predicateReadOnly}
            />
          ) : isEnum ? (
            <SearchableSelect
              value={node.value}
              onChange={(v) =>
                updateNode(node.id, (n) =>
                  n.kind === "condition" ? { ...n, value: v } : n,
                )
              }
              options={enumValues}
              index={index}
              placeholder="select a value…"
              disabled={predicateReadOnly}
            />
          ) : (
            <div className="flex min-w-[200px] flex-1 flex-col gap-0.5">
              <Input
                aria-label="value"
                data-testid={`predicate-value-${index}`}
                value={node.value}
                onChange={(e) =>
                  updateNode(node.id, (n) =>
                    n.kind === "condition"
                      ? { ...n, value: e.target.value }
                      : n,
                  )
                }
                inputMode={isNumber ? "decimal" : "text"}
                disabled={predicateReadOnly}
                placeholder={
                  numericOp
                    ? "e.g. 0.8"
                    : isNumber
                      ? "0.0–1.0"
                      : node.op === "regex"
                        ? "regular expression"
                        : "value"
                }
                className="flex-1"
              />
              {node.op === "regex" && (
                <span className="text-meta text-muted-foreground">
                  RE2 syntax · matched against the field value
                </span>
              )}
              {numericOp ? (
                <span className="text-meta text-muted-foreground">
                  Numeric comparison — value is parsed as a number
                </span>
              ) : (
                isNumber && (
                  <span className="text-meta text-muted-foreground">
                    Numeric field — risk score is 0.0–1.0
                  </span>
                )
              )}
            </div>
          )}

          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="remove condition"
            data-testid={`predicate-remove-${index}`}
            disabled={
              predicateReadOnly ||
              (parent.children.length === 1 && parent === tree)
            }
            onClick={() => removeNode(node.id)}
          >
            <Trash2 className="size-4" />
          </Button>
        </div>
        {err && (
          <p
            data-testid={`predicate-error-${index}`}
            className="pl-1 text-meta text-rose-600 dark:text-rose-400"
          >
            {err}
          </p>
        )}
        {numErr && (
          <p
            data-testid={`predicate-num-error-${index}`}
            className="pl-1 text-meta text-rose-600 dark:text-rose-400"
          >
            {numErr}
          </p>
        )}
        {issues.map((iss, i) => (
          <p
            key={`${iss.level}-${i}`}
            data-testid={`predicate-semantic-${index}-${i}`}
            className={cn(
              "pl-1 text-meta",
              iss.level === "error"
                ? "text-rose-600 dark:text-rose-400"
                : "text-amber-600 dark:text-amber-400",
            )}
          >
            {iss.message}
          </p>
        ))}
      </div>
    )
  }

  const renderGroup = (
    group: GroupNode,
    path: string,
    isRoot: boolean,
  ): React.ReactNode => {
    return (
      <div
        key={group.id}
        data-testid={`predicate-group-${path}`}
        className={cn(
          "flex flex-col gap-3",
          !isRoot &&
            "rounded-md border border-border bg-muted/20 p-3 pl-4",
        )}
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">Match</span>
          <Select
            items={COMBINATOR_ITEMS}
            value={group.combinator}
            disabled={predicateReadOnly}
            onValueChange={(v) =>
              updateNode(group.id, (n) =>
                n.kind === "group"
                  ? { ...n, combinator: v === "any_of" ? "any_of" : "all_of" }
                  : n,
              )
            }
          >
            <SelectTrigger
              className="h-8 w-[110px]"
              data-testid={`predicate-combinator-${path}`}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all_of">ALL</SelectItem>
              <SelectItem value="any_of">ANY</SelectItem>
            </SelectContent>
          </Select>
          <span className="text-xs text-muted-foreground">
            of the following
          </span>
          <label className="ml-2 flex items-center gap-1.5 text-xs">
            <Switch
              checked={group.negated}
              disabled={predicateReadOnly}
              onCheckedChange={(checked) =>
                updateNode(group.id, (n) =>
                  n.kind === "group" ? { ...n, negated: Boolean(checked) } : n,
                )
              }
              data-testid={`predicate-not-${path}`}
            />
            <span>NOT (invert this group)</span>
          </label>
          {!isRoot && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="remove group"
              data-testid={`predicate-group-remove-${path}`}
              disabled={predicateReadOnly}
              onClick={() => removeNode(group.id)}
            >
              <Trash2 className="size-4" />
            </Button>
          )}
        </div>

        <div className="flex flex-col gap-2">
          {group.children.map((child, i) =>
            child.kind === "condition"
              ? renderCondition(
                  child,
                  group,
                  isRoot ? String(i) : `${path}-${i}`,
                )
              : renderGroup(
                  child,
                  isRoot ? String(i) : `${path}-${i}`,
                  false,
                ),
          )}
        </div>

        {(semanticByNode.get(group.id) ?? []).map((iss, i) => (
          <p
            key={`g-${iss.level}-${i}`}
            data-testid={`predicate-group-semantic-${path}-${i}`}
            className={cn(
              "pl-1 text-meta",
              iss.level === "error"
                ? "text-rose-600 dark:text-rose-400"
                : "text-amber-600 dark:text-amber-400",
            )}
          >
            {iss.message}
          </p>
        ))}

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="w-fit"
            data-testid={
              isRoot ? "predicate-add-row" : `predicate-add-condition-${path}`
            }
            disabled={predicateReadOnly}
            onClick={() => addToGroup(group.id, newCondition())}
          >
            <Plus className="size-3.5" />
            Add condition
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="w-fit"
            data-testid={
              isRoot ? "predicate-add-group" : `predicate-add-group-${path}`
            }
            disabled={predicateReadOnly}
            onClick={() => addToGroup(group.id, newGroup("any_of"))}
          >
            <FolderPlus className="size-3.5" />
            Add group
          </Button>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-testid="rule-builder">
      <div className="grid flex-1 grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
        {/* ── LEFT: the form ── */}
        <div className="flex min-w-0 flex-col gap-6 pb-2">
          {/* Templates — create screen only */}
      {!isEdit && (
        <section
          className="flex flex-col gap-3 rounded-md border border-border bg-card p-4"
          data-testid="rule-templates"
        >
          <div className="flex items-center gap-1.5">
            <Sparkles className="size-4 text-muted-foreground" />
            <h2 className="text-sm font-semibold">Start from a template</h2>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {RULE_TEMPLATES.map((t) => (
              <button
                key={t.id}
                type="button"
                data-testid={`rule-template-${t.id}`}
                onClick={() => applyDraft(t.rule)}
                className="flex flex-col gap-1 rounded-md border border-border bg-card p-3 text-left transition-colors hover:border-primary/50 hover:bg-muted/40"
              >
                <span className="text-sm font-medium">{t.title}</span>
                <span className="text-meta text-muted-foreground">
                  {t.description}
                </span>
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Identity */}
      <section className="flex flex-col gap-3 rounded-md border border-border bg-card p-4">
        <h2 className="text-sm font-semibold">Identity</h2>
        <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-[260px] flex-1">
          <FieldLabel
            htmlFor="rule-name"
            label="Rule name"
            testid="rule-name"
            helper="A short, human name shown in the rules list."
          />
          <Input
            id="rule-name"
            data-testid="rule-name-input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. tool-deny surge"
            className="mt-1"
            disabled={nameReadOnly}
          />
        </div>
        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <Switch
              checked={enabled}
              onCheckedChange={(v) => setEnabled(Boolean(v))}
              data-testid="rule-enabled-switch"
            />
            <span>{enabled ? "Enabled" : "Disabled"}</span>
          </label>
          <span
            aria-hidden
            className="h-5 w-px bg-border/70"
          />
          <label
            className="flex items-center gap-1.5 text-meta text-muted-foreground"
            title="Edit the raw rule JSON directly (power users)"
          >
            <Braces className="size-3.5" />
            <span>Edit as JSON</span>
            <Switch
              checked={advanced}
              disabled={predicateReadOnly}
              onCheckedChange={(v) => onToggleAdvanced(Boolean(v))}
              data-testid="rule-advanced-toggle"
            />
          </label>
        </div>
        </div>
      </section>

      {advanced ? (
        <section className="flex flex-col gap-2">
          <FieldLabel
            label="Raw rule JSON"
            testid="rule-raw"
            helper="Power-user escape — Zod-validated against the DSL shape."
          />
          <Textarea
            data-testid="rule-raw-json"
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            spellCheck={false}
            disabled={predicateReadOnly}
            className="min-h-[360px] font-mono text-xs"
          />
        </section>
      ) : (
        <>
          {/* Conditions */}
          <section className="flex flex-col gap-3 rounded-md border border-border bg-card p-4">
            <div className="flex items-center gap-1.5">
              <h2 className="text-sm font-semibold">Conditions</h2>
              <FieldLabel
                label=""
                testid="rule-conditions"
                helpTitle="Conditions"
                help={
                  <>
                    An event must satisfy this tree to count toward the
                    measure. Use nested groups for AND/OR mixes; NOT inverts
                    a whole group.
                  </>
                }
              />
            </div>
            {renderGroup(tree, "root", true)}
          </section>

          {/* Trigger — measure / threshold / window */}
          <section className="grid grid-cols-1 gap-4 rounded-md border border-border bg-card p-4 md:grid-cols-3">
            <h2 className="text-sm font-semibold md:col-span-3">
              Trigger — when does it fire?
            </h2>
            <div>
              <FieldLabel
                label="Measure"
                testid="rule-metric"
                helpTitle="What to measure"
                help={
                  <ul className="list-disc space-y-0.5 pl-4">
                    <li>
                      <b>Count</b> — total matching events.
                    </li>
                    <li>
                      <b>Distinct count</b> — unique values of the arg field.
                    </li>
                    <li>
                      <b>Average risk</b> — mean risk score.
                    </li>
                    <li>
                      <b>Deny rate</b> — % of matches with outcome=deny
                      (threshold is 0–100).
                    </li>
                    <li>
                      <b>Risk percentile</b> — risk at the arg percentile
                      (arg 0–1).
                    </li>
                  </ul>
                }
              />
              <Select
                items={metricItems}
                value={metric}
                onValueChange={(v) =>
                  setMetric((v as AlertRuleMetric) ?? "count")
                }
              >
                <SelectTrigger
                  className="mt-1 h-9"
                  data-testid="rule-metric-select"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(schema?.metrics ?? []).map((m) => (
                    <SelectItem key={m.value} value={m.value}>
                      {m.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {metricNeedsArg && (
              <div>
                <FieldLabel
                  htmlFor="rule-metric-arg"
                  label={metricMeta?.arg_label ?? "Metric argument"}
                  testid="rule-metric-arg"
                  required
                  helper="Required for the selected measure."
                />
                <Input
                  id="rule-metric-arg"
                  data-testid="rule-metric-arg-input"
                  value={metricArg}
                  onChange={(e) => setMetricArg(e.target.value)}
                  placeholder={metric === "p_risk" ? "0.95" : "agent_id"}
                  className="mt-1"
                />
              </div>
            )}
            <div>
              <FieldLabel
                htmlFor="rule-threshold"
                label="Trigger when the measured value is ≥"
                testid="rule-threshold"
                helper="The rule fires once the measure reaches this number."
              />
              <Input
                id="rule-threshold"
                type="number"
                data-testid="rule-threshold-input"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                className="mt-1"
              />
            </div>
            <div>
              <FieldLabel
                label="Within"
                testid="rule-window"
                helpTitle="Evaluation window"
                help={
                  <>
                    A sliding window of 60s–86400s. The measure is computed
                    over events in the trailing window.
                  </>
                }
                helper={`= ${windowSecs} seconds under the hood.`}
              />
              <div className="mt-1 flex items-center gap-2">
                <Input
                  type="number"
                  data-testid="rule-window-input"
                  value={windowAmount}
                  min={1}
                  onChange={(e) =>
                    setWindow(Number(e.target.value), windowUnit)
                  }
                  className="w-24"
                />
                <Select
                  items={windowUnitItems}
                  value={windowUnit}
                  onValueChange={(v) =>
                    setWindow(
                      windowAmount,
                      v === "hours" ? "hours" : "minutes",
                    )
                  }
                >
                  <SelectTrigger
                    className="h-9 w-[120px]"
                    data-testid="rule-window-unit"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="minutes">Minutes</SelectItem>
                    <SelectItem value="hours">Hours</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </section>

          {/* Alert output — severity / title */}
          <section className="grid grid-cols-1 gap-4 rounded-md border border-border bg-card p-4 md:grid-cols-[200px_minmax(0,1fr)]">
            <h2 className="text-sm font-semibold md:col-span-2">
              Alert output — what the alert says
            </h2>
            <div>
              <FieldLabel
                label="Severity"
                testid="rule-severity"
                helper="How loud the resulting alert is."
              />
              <Select
                items={severityItems}
                value={actionSeverity}
                onValueChange={(v) =>
                  setActionSeverity((v as AlertSeverity) ?? "warning")
                }
              >
                <SelectTrigger
                  className="mt-1 h-9"
                  data-testid="rule-severity-select"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ACTION_SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {s}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div>
              <FieldLabel
                htmlFor="rule-title-template"
                label="Alert title"
                testid="rule-title"
                helpTitle="Alert title"
                help={
                  <>
                    Shown on the fired alert. Supports tokens:{" "}
                    {TOKENS.join(" ")}
                  </>
                }
              />
              <Input
                id="rule-title-template"
                data-testid="rule-title-template-input"
                value={titleTemplate}
                onChange={(e) => setTitleTemplate(e.target.value)}
                className="mt-1"
              />
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <span className="text-eyebrow uppercase tracking-[0.04em] text-fg-tertiary">
                  insert token
                </span>
                {TOKENS.map((tk) => (
                  <button
                    key={tk}
                    type="button"
                    data-testid={`rule-title-token-${tk
                      .replace(/[^a-z_]/gi, "")
                      .toLowerCase()}`}
                    onClick={() => setTitleTemplate(titleTemplate + tk)}
                    title={`Insert ${tk} into the title`}
                    className="rounded-sm border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-meta text-muted-foreground transition-colors hover:border-primary/50 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {tk}
                  </button>
                ))}
              </div>
              <p
                data-testid="rule-title-preview"
                className="mt-2 rounded-sm bg-muted/30 px-2 py-1 text-meta"
              >
                <span className="text-fg-tertiary">Preview: </span>
                <span className="text-foreground">
                  {previewTemplate(titleTemplate)}
                </span>
              </p>
            </div>
          </section>

          {/* Advanced settings — collapsed by default */}
          <Disclosure summary="Advanced settings" testid="rule-advanced-section">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div>
                <FieldLabel
                  htmlFor="rule-group-by"
                  label="Group by (optional)"
                  testid="rule-group-by"
                  helpTitle="Group by"
                  help={
                    <>
                      Split the measure by this field (e.g. per agent).
                      Splitting forces the <b>Scheduled</b> evaluation mode.
                    </>
                  }
                  helper="Splitting by a field forces the Scheduled evaluation mode."
                />
                <Input
                  id="rule-group-by"
                  data-testid="rule-group-by-input"
                  value={groupBy}
                  onChange={(e) => setGroupBy(e.target.value)}
                  placeholder="agent_id"
                  className="mt-1"
                />
              </div>
              <div>
                <FieldLabel
                  label="Evaluation mode"
                  testid="rule-plane"
                  helpTitle="Evaluation mode"
                  help={
                    <ul className="list-disc space-y-0.5 pl-4">
                      <li>
                        <b>Automatic</b> — streaming if window ≤ 1h and no
                        group-by, else scheduled (recommended).
                      </li>
                      <li>
                        <b>Real-time streaming</b> — evaluated as events
                        arrive.
                      </li>
                      <li>
                        <b>Scheduled query</b> — periodic query (required for
                        group-by).
                      </li>
                    </ul>
                  }
                />
                <Select
                  items={planeItems}
                  value={plane}
                  onValueChange={(v) =>
                    setPlane((v as AlertRulePlane) ?? "auto")
                  }
                >
                  <SelectTrigger
                    className="mt-1 h-9"
                    data-testid="rule-plane-select"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(schema?.planes ?? []).map((p) => (
                      <SelectItem key={p.value} value={p.value}>
                        {p.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              {plane === "scheduled" && (
                <div>
                  <FieldLabel
                    htmlFor="rule-schedule"
                    label="Schedule interval (secs)"
                    testid="rule-schedule"
                    helper="How often the scheduled query runs (30–86400s)."
                  />
                  <Input
                    id="rule-schedule"
                    type="number"
                    data-testid="rule-schedule-input"
                    value={scheduleSecs}
                    onChange={(e) => setScheduleSecs(Number(e.target.value))}
                    className="mt-1"
                  />
                </div>
              )}
              <div>
                <FieldLabel
                  htmlFor="rule-alert-type"
                  label="Alert type tag"
                  testid="rule-alert-type"
                  helper="A slug grouping alerts of this kind."
                />
                <Input
                  id="rule-alert-type"
                  data-testid="rule-alert-type-input"
                  value={alertType}
                  onChange={(e) => setAlertType(e.target.value)}
                  className="mt-1"
                />
              </div>
              <div className="md:col-span-2">
                <FieldLabel
                  htmlFor="rule-dedup-template"
                  label="Group duplicate alerts by"
                  testid="rule-dedup"
                  helpTitle="Deduplication key"
                  help={
                    <>
                      Alerts with the same rendered key are merged into one
                      (occurrence count increments). Tokens:{" "}
                      {TOKENS.join(" ")}
                    </>
                  }
                />
                <Input
                  id="rule-dedup-template"
                  data-testid="rule-dedup-template-input"
                  value={dedupTemplate}
                  onChange={(e) => setDedupTemplate(e.target.value)}
                  className="mt-1"
                />
                <div className="mt-1 flex flex-wrap gap-1">
                  {TOKENS.map((tk) => (
                    <Badge
                      key={tk}
                      variant="outline"
                      className="font-mono text-meta"
                    >
                      {tk}
                    </Badge>
                  ))}
                </div>
                <p
                  data-testid="rule-dedup-preview"
                  className="mt-1 text-meta text-muted-foreground"
                >
                  Preview: {previewTemplate(dedupTemplate)}
                </p>
              </div>
              <label className="flex items-center gap-2 text-sm md:col-span-2">
                <Switch
                  checked={suppressSystem}
                  onCheckedChange={(v) => setSuppressSystem(Boolean(v))}
                  data-testid="rule-suppress-system-switch"
                />
                <span>
                  Replace the built-in alert of this type (suppress the
                  duplicate)
                </span>
              </label>
            </div>
          </Disclosure>
        </>
      )}

      {/* Dry-run simulator */}
      <section className="flex flex-col gap-3 rounded-md border border-border bg-card p-4">
        <div className="flex items-center justify-between">
          <div className="flex flex-col gap-0.5">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <FlaskConical className="size-4" />
              Dry-run simulator
            </h2>
            <p
              data-testid="rule-sim-subtext"
              className="text-xs text-muted-foreground"
            >
              Dry-run this draft against events you paste (empty = one
              auto-derived sample event).
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            data-testid="rule-simulate-btn"
            disabled={simMut.isPending}
            onClick={() => simMut.mutate()}
          >
            {simMut.isPending ? (
              <Loader2 className="size-3.5 animate-spin" />
            ) : (
              <FlaskConical className="size-3.5" />
            )}
            Simulate
          </Button>
        </div>
        <Textarea
          data-testid="rule-sim-events"
          value={simEvents}
          onChange={(e) => setSimEvents(e.target.value)}
          spellCheck={false}
          placeholder="Optional: JSON array of synthetic events. Empty = one auto-derived sample event."
          className="min-h-[120px] font-mono text-xs"
        />
        {simResult && (
          <div
            data-testid="rule-sim-result"
            className={cn(
              "rounded-md border px-3 py-2 text-sm",
              simResult.would_fire
                ? "border-rose-500/50 bg-rose-500/10 text-rose-700 dark:text-rose-400"
                : "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
            )}
          >
            <span className="font-mono">
              matched {simResult.matched}/{simResult.total} ·{" "}
              {simResult.would_fire ? "WOULD FIRE" : "would not fire"}
            </span>
          </div>
        )}
      </section>
        </div>

        {/* ── RIGHT: sticky live rail (the rule "contract") ── */}
        <aside
          aria-label="Live rule summary and match preview"
          className="flex flex-col gap-4 lg:sticky lg:top-4 lg:max-h-[calc(100vh-7rem)] lg:self-start lg:overflow-y-auto lg:pr-0.5"
        >
          {/* Live plain-language summary */}
          <div
            data-testid="rule-summary"
            className="rounded-md border border-border bg-card px-4 py-3 text-sm leading-relaxed"
          >
            <span className="mb-1.5 block text-eyebrow uppercase tracking-[0.04em] text-fg-tertiary">
              Rule contract
            </span>
            <SummaryText text={summaryText} />
            <div
              data-testid="rule-plane-badge"
              title={
                planeInfo.plane === "streaming"
                  ? "Evaluated on the live audit stream — alerts fire within milliseconds of the events arriving."
                  : `This rule is evaluated by a periodic query every ${humanInterval(
                      planeInfo.intervalSecs ?? 0,
                    )} (a window > 1h, a group-by, or an explicit scheduled plane routes it off the real-time engine).`
              }
              className={cn(
                "mt-2 inline-flex items-center gap-1.5 rounded-sm px-1.5 py-0.5 text-eyebrow uppercase tracking-[0.04em]",
                planeInfo.plane === "streaming"
                  ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                  : "bg-amber-500/10 text-amber-700 dark:text-amber-400",
              )}
            >
              {planeInfo.plane === "streaming"
                ? "⚡ Real-time"
                : `⏱ Polled every ${humanInterval(
                    planeInfo.intervalSecs ?? 0,
                  )}`}
            </div>
            {planeInfo.plane === "streaming" &&
              (metric === "distinct_count" || metric === "p_risk") && (
                <p
                  data-testid="rule-sketch-caveat"
                  className="mt-1.5 text-meta leading-snug text-fg-secondary"
                >
                  Sketch-based metric (
                  {metric === "distinct_count"
                    ? "approx. distinct count"
                    : "approx. risk percentile"}
                  ): the in-memory sketch is rebuilt over one window after
                  a process restart, so a breach already in progress
                  during a restart can be missed for up to{" "}
                  {humanInterval(windowSecs)}. Scalar metrics
                  (count/deny-rate/avg-risk) are state-restored and not
                  affected.
                </p>
              )}
          </div>

          {/* Live "matches current logs" preview — advisory. */}
          <RuleLogMatchPreview draft={previewDraft} />

          {/* Firings + Backtest — edit screen only. */}
          {isEdit && ruleId !== "new" && (
            <RuleFiringsPanel ruleId={ruleId} wsId={wsId} pId={pId} />
          )}
          {isEdit && ruleId !== "new" && (
            <RuleBacktestPanel ruleId={ruleId} />
          )}
        </aside>
      </div>

      {/* ── Sticky action footer ── */}
      <div
        role="group"
        aria-label="Save or cancel this rule"
        className="sticky bottom-0 z-10 mt-6 flex flex-col gap-3 border-t border-border bg-background/95 py-3 backdrop-blur supports-[backdrop-filter]:bg-background/80"
      >
      {saveIssues.length > 0 && (
        <ul
          data-testid="rule-save-issues"
          role="alert"
          aria-live="assertive"
          className="flex flex-col gap-1 rounded-md border border-rose-500/50 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-400"
        >
          {saveIssues.map((iss, i) => (
            <li
              key={`${iss.path}-${i}`}
              data-testid={`rule-save-issue-${i}`}
              className="flex flex-wrap gap-x-2"
            >
              <span className="font-mono font-semibold">{iss.path}</span>
              <span>{iss.message}</span>
            </li>
          ))}
        </ul>
      )}

      {/* Save bar */}
      <div className="flex items-center gap-3">
        <Button
          type="button"
          data-testid="rule-save-btn"
          disabled={saveMut.isPending}
          onClick={onSave}
        >
          {saveMut.isPending ? (
            <Loader2 className="size-4 animate-spin" />
          ) : (
            <Save className="size-4" />
          )}
          Save rule
        </Button>
        <Button
          type="button"
          variant="ghost"
          data-testid="rule-cancel-btn"
          onClick={() => router.push(`${base}/alert-rules`)}
        >
          Cancel
        </Button>
      </div>
      </div>
    </div>
  )
}
