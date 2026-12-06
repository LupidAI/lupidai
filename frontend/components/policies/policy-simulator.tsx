"use client"

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Grid3x3,
  History,
  Loader2,
  Play,
  SlidersHorizontal,
} from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue } from "@/components/ui/select"
import { StatusBadge } from "@/components/ui/status-badge"
import { Switch } from "@/components/ui/switch"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { accessLabel, parseCedarRules } from "@/components/policies/effective-access-card"
import { fetchLiveAgentSchema } from "@/hooks/use-schema-dimensions"
import { api } from "@/lib/api"
import { outcomeToken } from "@/lib/audit-outcome"
import { humanizeAction } from "@/lib/humanize"
import type { Intent } from "@/lib/status"
import type { Agent, PolicySimResult, PolicySimulateRequest } from "@/lib/types"
import { cn } from "@/lib/utils"

// PolicySimulator (W6-T6, UX-44) — "Can [agent] [do …] on [resource] as
// [customer] [tier]?" Extracted from the Policies page. The sentence form
// needs no Cedar vocabulary: actions are picked by their plain label and the
// raw request (action id, capabilities, the JSON body) lives behind an
// "Edit raw request" disclosure. Matrix mode and history are unchanged.

/**
 * Simulating against an UNSAVED draft is deferred (plan §7): the inline
 * `policy_source` path evaluates only the supplied text, not the full set
 * the engine enforces, so the toggle stays disabled until a backend ticket
 * makes the two equivalent. When true, the draft is sent as `policy_source`.
 */
const SIMULATE_DRAFT_SUPPORTED: boolean = false

// ── Action vocabulary ────────────────────────────────────────────────────────
// The agent-action ids the simulator offers (the old quick chips). Labels go
// through `humanizeAction` where it knows the id.

type ActionGroup = "Web" | "MCP" | "Tools"

interface SimAction {
  id: string
  label: string
  group: ActionGroup
  /** Placeholder for the resource field when this action is picked. */
  resourceHint: string
}

const SIM_ACTIONS: readonly SimAction[] = [
  { id: "http.get", label: humanizeAction("http.get"), group: "Web", resourceHint: "a website, e.g. api.stripe.com" },
  { id: "http.post", label: humanizeAction("http.post"), group: "Web", resourceHint: "a website, e.g. api.stripe.com" },
  { id: "http.put", label: humanizeAction("http.put"), group: "Web", resourceHint: "a website, e.g. api.stripe.com" },
  { id: "http.patch", label: humanizeAction("http.patch"), group: "Web", resourceHint: "a website, e.g. api.stripe.com" },
  { id: "http.delete", label: humanizeAction("http.delete"), group: "Web", resourceHint: "a website, e.g. api.stripe.com" },
  { id: "mcp.tool.call", label: humanizeAction("mcp.tool.call"), group: "MCP", resourceHint: "a tool name, e.g. search_issues" },
  { id: "mcp.tools.list", label: "List an MCP server's tools", group: "MCP", resourceHint: "an MCP server, e.g. github" },
  { id: "tool:read", label: "Use a read-only tool", group: "Tools", resourceHint: "a tool name, e.g. search" },
  { id: "tool:write", label: "Use a tool that changes data", group: "Tools", resourceHint: "a tool name, e.g. create_ticket" },
]
const ACTION_GROUPS: readonly ActionGroup[] = ["Web", "MCP", "Tools"]
const SIM_ACTION_BY_ID = new Map(SIM_ACTIONS.map(a => [a.id, a]))

/** Plain label for any action id, including ones typed in the raw request. */
export function simActionLabel(id: string): string {
  return SIM_ACTION_BY_ID.get(id)?.label ?? accessLabel(id)
}

function lowerFirst(s: string): string {
  return s ? s.charAt(0).toLowerCase() + s.slice(1) : s
}

// ── Request helpers ──────────────────────────────────────────────────────────

const SIM_HISTORY_MAX = 5
// Matrix mode fans out one simulate call per (action × resource) cell. Cap the
// grid so a fat comma list can't trigger an unbounded burst of API calls.
const MATRIX_MAX_AXIS = 6
const MATRIX_MAX_CELLS = MATRIX_MAX_AXIS * MATRIX_MAX_AXIS // 36

/** Split a comma/whitespace-separated list into a de-duped list. */
export function parseAxis(raw: string): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const tok of raw.split(/[,\s]+/)) {
    const t = tok.trim()
    if (t && !seen.has(t)) {
      seen.add(t)
      out.push(t)
    }
  }
  return out
}

// The principal-dimension `context` the backend threads into
// `AuthzRequest.context`, so `principal.customer_id` / `principal.capabilities`
// resolve in the dry-run as they do at runtime. `capabilities` is a Cedar
// Set<String> (ADR-0015), so it ships as an array.
export function buildPrincipalContext(
  customerId: string,
  userTier: string,
  capabilities: string[],
): Record<string, unknown> | undefined {
  const ctx: Record<string, unknown> = {}
  if (customerId.trim()) ctx.customer_id = customerId.trim()
  if (userTier.trim()) ctx.user_tier = userTier.trim()
  if (capabilities.length > 0) ctx.capabilities = capabilities
  return Object.keys(ctx).length > 0 ? ctx : undefined
}

// ── Verdict ──────────────────────────────────────────────────────────────────

export type SimVerdict = "allowed" | "blocked" | "approval"

const HITL_RE = /^require_hitl(?::|$)/

export function verdictOf(result: PolicySimResult): SimVerdict {
  if (result.outcome === "Allow") return "allowed"
  if ((result.advice ?? []).some(a => HITL_RE.test(a.trim()))) return "approval"
  return "blocked"
}

const VERDICT: Record<SimVerdict, { intent: Intent; label: string; headline: string }> = {
  allowed: { intent: "ok", label: "Allowed", headline: "Request permitted" },
  blocked: { intent: "danger", label: "Blocked", headline: "Request blocked" },
  approval: { intent: "pending", label: "Needs approval", headline: "Request needs approval" },
}

/** "2 approvals · times out after 5 min" from `require_hitl:approvals=2,timeout=300`. */
function approvalDetail(advice: string[] | undefined): string | null {
  const hitl = (advice ?? []).find(a => HITL_RE.test(a.trim()))
  if (!hitl) return null
  const params = new Map<string, string>()
  const body = hitl.split(":").slice(1).join(":")
  for (const kv of body.split(",")) {
    const [k, v] = kv.split("=").map(s => s?.trim())
    if (k && v) params.set(k, v)
  }
  const parts: string[] = []
  const approvals = Number(params.get("approvals"))
  if (Number.isFinite(approvals) && approvals > 0) parts.push(`${approvals} ${approvals === 1 ? "approval" : "approvals"}`)
  const timeout = Number(params.get("timeout"))
  if (Number.isFinite(timeout) && timeout > 0) {
    parts.push(`times out after ${timeout >= 60 && timeout % 60 === 0 ? `${timeout / 60} min` : `${timeout} s`}`)
  }
  return parts.length > 0 ? parts.join(" · ") : null
}

/**
 * The matched rule, in plain words. When the policy names its rules with
 * `@id("…")` the rule is found and summarised; otherwise the effect alone is
 * described (engine ids such as `policy3` number the whole tenant set, so
 * they can't be mapped back to a line of this file).
 */
export function describeMatch(result: PolicySimResult, policyText?: string): string {
  const verdict = verdictOf(result)
  const ruleId = result.rule_id
  if (ruleId && policyText) {
    const escaped = ruleId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    const m = new RegExp(`@id\\(\\s*"${escaped}"\\s*\\)`).exec(policyText)
    if (m) {
      const annotationLine = policyText.slice(0, m.index).split("\n").length
      const rule = parseCedarRules(policyText).find(r => r.line >= annotationLine)
      if (rule) {
        const what = rule.actions.map(accessLabel).join(", ")
        const verb = rule.effect === "forbid" ? "blocks" : rule.requiresApproval ? "asks for approval for" : "allows"
        return `Rule “${ruleId}” (line ${rule.line}) ${verb}: ${lowerFirst(what)}${rule.conditional ? ", when its conditions match" : ""}.`
      }
    }
  }
  if (verdict === "allowed") return ruleId ? "A permit rule in the saved policy allows this." : "The saved policy allows this."
  if (verdict === "approval") {
    const detail = approvalDetail(result.advice)
    return `A rule asks a person to approve this before it runs${detail ? ` (${detail})` : ""}.`
  }
  if (ruleId) return "A forbid rule in the saved policy blocks this."
  if (result.reason) return "Blocked before any policy rule applied."
  return "No rule allows this, so it is blocked by default."
}

// ── Matrix grid ──────────────────────────────────────────────────────────────

type MatrixCell = {
  action: string
  resource: string
  result?: PolicySimResult
  error?: string
}

// Allow/deny surface for the SAME principal across actions × resources.
// Colours route through `outcomeToken()` (no hardcoded hex). Clicking a cell
// reveals its reason + rule inline.
function MatrixGrid({
  cells,
  actions,
  resources,
  running,
  truncated,
}: {
  cells: MatrixCell[]
  actions: string[]
  resources: string[]
  running: boolean
  truncated: boolean
}) {
  const [selected, setSelected] = useState<string | null>(null)
  const byKey = useMemo(() => {
    const m = new Map<string, MatrixCell>()
    for (const c of cells) m.set(`${c.action} ${c.resource}`, c)
    return m
  }, [cells])

  const selectedCell = selected ? byKey.get(selected) ?? null : null

  return (
    <div className="space-y-2">
      <div className="overflow-x-auto border border-border">
        <table data-testid="sim-matrix-grid" className="w-full border-collapse text-body">
          <thead>
            <tr>
              <th className="p-1.5 text-left text-meta font-normal text-fg-tertiary border-b border-r border-border">
                Action / resource
              </th>
              {resources.map(r => (
                <th
                  key={r}
                  className="p-1.5 text-left font-mono font-normal text-meta text-fg-secondary border-b border-border max-w-[120px] truncate"
                  title={r}
                >
                  {r}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {actions.map(action => (
              <tr key={action}>
                <td
                  className="p-1.5 text-meta text-fg-secondary border-r border-border max-w-[120px] truncate"
                  title={action}
                >
                  {simActionLabel(action)}
                </td>
                {resources.map(resource => {
                  const key = `${action} ${resource}`
                  const cell = byKey.get(key)
                  const outcome = cell?.result?.outcome
                  const token = cell?.error
                    ? null
                    : outcome
                      ? outcomeToken(outcome === "Allow" ? "allowed" : "blocked")
                      : null
                  const isSelected = selected === key
                  return (
                    <td key={resource} className="p-0.5">
                      <button
                        type="button"
                        data-testid={`sim-matrix-cell-${action}-${resource}`}
                        data-outcome={cell?.error ? "error" : (outcome ?? "pending")}
                        onClick={() => setSelected(isSelected ? null : key)}
                        title={cell?.error ?? cell?.result?.reason ?? outcome ?? "pending"}
                        className={cn(
                          "w-full h-8 flex items-center justify-center border transition-all cursor-pointer text-meta",
                          isSelected ? "ring-1 ring-ring" : "",
                          !cell || (!outcome && !cell.error)
                            ? "border-border bg-muted/30 text-muted-foreground"
                            : "border-transparent",
                          cell?.error && "bg-[color:var(--status-danger-bg)] text-[color:var(--status-danger-fg)]",
                        )}
                        style={token ? { backgroundColor: token, color: "var(--audit-outcome-fg, #fff)" } : undefined}
                      >
                        {cell?.error
                          ? "Error"
                          : outcome === "Allow"
                            ? "Allowed"
                            : outcome === "Deny"
                              ? "Blocked"
                              : running
                                ? "…"
                                : "—"}
                      </button>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {truncated && (
        <p className="text-body text-[color:var(--status-warn-fg)]">
          Grid truncated to {MATRIX_MAX_AXIS}×{MATRIX_MAX_AXIS}. Some requested cells were not run.
        </p>
      )}

      {selectedCell && (selectedCell.result || selectedCell.error) && (
        <div
          data-testid="sim-matrix-cell-detail"
          className={cn(
            "border p-3 space-y-1.5",
            selectedCell.result?.outcome === "Deny" || selectedCell.error
              ? "border-[color:var(--status-danger-border)] bg-[color:var(--status-danger-bg)]"
              : "border-border bg-muted/20",
          )}
        >
          <p className="text-meta text-fg-secondary">
            {simActionLabel(selectedCell.action)} on <span className="font-mono">{selectedCell.resource}</span>
          </p>
          {selectedCell.error && (
            <p className="text-body text-[color:var(--status-danger-fg)] break-words">{selectedCell.error}</p>
          )}
          {selectedCell.result && <p className="text-body text-foreground">{describeMatch(selectedCell.result)}</p>}
          {selectedCell.result?.rule_id && (
            <div className="flex items-start gap-2">
              <span className="text-body text-fg-tertiary w-14 shrink-0 pt-px">Rule</span>
              <code className="text-body font-mono text-fg-secondary break-all">{selectedCell.result.rule_id}</code>
            </div>
          )}
          {selectedCell.result?.reason && (
            <div className="flex items-start gap-2">
              <span className="text-body text-fg-tertiary w-14 shrink-0 pt-px">Reason</span>
              <span className="text-body text-fg-secondary break-words">{selectedCell.result.reason}</span>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ── Component ────────────────────────────────────────────────────────────────

type SimHistoryEntry = {
  id: string
  agentId: string
  action: string
  resource: string
  /** Principal context the run used (trimmed; "" when blank). */
  customerId: string
  userTier: string
  result: PolicySimResult
  ts: number
}

/** The request a shown result was produced by. */
type SimRunFor = {
  agentId: string
  action: string
  resource: string
  customerId: string
  userTier: string
  draft: boolean
}

function formatTs(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
}

const RUN_BUTTON_CLASS = cn(
  "w-full font-medium",
  "bg-foreground text-background border border-foreground/15",
  "hover:bg-foreground/92 hover:border-foreground/25",
  "disabled:bg-muted disabled:text-muted-foreground disabled:border-border disabled:cursor-not-allowed",
  "shadow-none",
)

export interface PolicySimulatorProps {
  workspaceId: string
  projectId: string
  /** For the tier suggestions (`/tenants/:id/user-tiers`). */
  tenantId?: string
  /** The agent being edited; the simulator follows it. */
  agentId: string
  /** Agents offered in the "Can [agent]" picker. */
  agents: Agent[]
  /** The saved policy text, used to name a matched `@id` rule. */
  savedPolicyText?: string
  /** The editor text, sent as `policy_source` once draft simulation is supported. */
  draftText?: string
  /** Draft simulation is Admin-only on the backend. */
  canTestDraft?: boolean
}

export function PolicySimulator({
  workspaceId,
  projectId,
  tenantId,
  agentId,
  agents,
  savedPolicyText,
  draftText,
  canTestDraft = false,
}: PolicySimulatorProps) {
  // The simulator follows the agent being edited; the picker can point it at
  // another agent until the edited agent changes.
  const [simAgentId, setSimAgentId] = useState(agentId)
  const [followedAgentId, setFollowedAgentId] = useState(agentId)
  if (agentId !== followedAgentId) {
    setFollowedAgentId(agentId)
    if (agentId) setSimAgentId(agentId)
  }

  const [simAction, setSimAction] = useState("")
  const [simResource, setSimResource] = useState("")
  const [simCustomerId, setSimCustomerId] = useState("")
  const [simUserTier, setSimUserTier] = useState("")
  const [simCapabilities, setSimCapabilities] = useState("")
  const [simResult, setSimResult] = useState<PolicySimResult | null>(null)
  // What the shown result was run for (the fields may change afterwards).
  const [resultFor, setResultFor] = useState<SimRunFor | null>(null)
  const [simHistory, setSimHistory] = useState<SimHistoryEntry[]>([])
  const [showHistory, setShowHistory] = useState(false)
  const [copiedJson, setCopiedJson] = useState(false)
  const [testDraft, setTestDraft] = useState(false)
  const draftActive = SIMULATE_DRAFT_SUPPORTED && canTestDraft && testDraft && !!draftText?.trim()

  const [matrixMode, setMatrixMode] = useState(false)
  const [matrixActions, setMatrixActions] = useState("")
  const [matrixResources, setMatrixResources] = useState("")
  const [matrixCells, setMatrixCells] = useState<MatrixCell[]>([])
  const [matrixRunning, setMatrixRunning] = useState(false)
  const [matrixTruncated, setMatrixTruncated] = useState(false)

  const copiedJsonTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(() => () => {
    if (copiedJsonTimerRef.current) clearTimeout(copiedJsonTimerRef.current)
  }, [])

  // ── Suggestions for the customer / tier fields (best effort) ──
  const tiersQ = useQuery({
    queryKey: ["tenant", tenantId ?? null, "user-tiers"],
    queryFn: () => api.userTiers.get(tenantId ?? ""),
    enabled: !!tenantId,
    retry: false,
    staleTime: 5 * 60_000,
  })
  const schemaQ = useQuery({
    queryKey: ["schema", "dimensions", "agent", simAgentId || null],
    queryFn: () => fetchLiveAgentSchema(simAgentId),
    enabled: !!simAgentId,
    retry: false,
    staleTime: 5 * 60_000,
  })
  const scopingDimension = schemaQ.data?.scoping_dimension ?? schemaQ.data?.definition?.scoping_dimension ?? undefined
  const customersQ = useQuery({
    queryKey: ["agents", simAgentId, "scopes", scopingDimension ?? null, "simulator"],
    queryFn: () => api.agents.scopes(simAgentId, scopingDimension ?? "", { limit: 50 }),
    enabled: !!simAgentId && !!scopingDimension,
    retry: false,
    staleTime: 60_000,
  })
  const tierOptions = tiersQ.data?.user_tier_vocab ?? []
  const customerOptions = useMemo(
    () => (customersQ.data?.entries ?? []).filter(e => !e.archived_at).map(e => {
      const name = typeof e.metadata?.display_name === "string" ? e.metadata.display_name : undefined
      return { value: e.value, label: name }
    }),
    [customersQ.data],
  )

  // ── Derived ──
  const capabilitiesList = useMemo(() => parseAxis(simCapabilities), [simCapabilities])
  const matrixActionList = useMemo(() => parseAxis(matrixActions), [matrixActions])
  const matrixResourceList = useMemo(() => parseAxis(matrixResources), [matrixResources])
  const matrixWouldTruncate = matrixActionList.length * matrixResourceList.length > MATRIX_MAX_CELLS

  const agentName = useCallback(
    (id: string) => agents.find(a => a.agent_id === id)?.name ?? null,
    [agents],
  )
  const agentOptions = useMemo(() => {
    const opts = agents.map(a => ({ value: a.agent_id, label: a.name || `agent ${a.agent_id.slice(0, 8)}` }))
    if (simAgentId && !opts.some(o => o.value === simAgentId)) {
      opts.unshift({ value: simAgentId, label: `agent ${simAgentId.slice(0, 8)}` })
    }
    return opts
  }, [agents, simAgentId])

  const isCustomAction = !!simAction && !SIM_ACTION_BY_ID.has(simAction)
  const actionItems = useMemo(() => {
    const items = SIM_ACTIONS.map(a => ({ value: a.id, label: a.label }))
    if (isCustomAction) items.push({ value: simAction, label: simActionLabel(simAction) })
    return items
  }, [isCustomAction, simAction])
  const resourceHint = SIM_ACTION_BY_ID.get(simAction)?.resourceHint ?? "a website, tool or MCP server"

  const requestBody = useCallback(
    (action: string, resource: string): PolicySimulateRequest => {
      const context = buildPrincipalContext(simCustomerId, simUserTier, capabilitiesList)
      return {
        agent_id: simAgentId,
        action,
        resource,
        ...(context ? { context } : {}),
        ...(draftActive && draftText ? { policy_source: draftText } : {}),
      }
    },
    [simAgentId, simCustomerId, simUserTier, capabilitiesList, draftActive, draftText],
  )
  const rawPreview = useMemo(() => {
    const body = requestBody(simAction, simResource)
    const { policy_source: src, ...rest } = body
    return JSON.stringify(src ? { ...rest, policy_source: "…your draft…" } : rest, null, 2)
  }, [requestBody, simAction, simResource])

  // ── Single run ──
  const simulate = useMutation({
    // The run is snapshotted when it starts, so edits made while it is in
    // flight (or afterwards) never change what the verdict describes.
    mutationFn: (run: SimRunFor) => api.policies.simulate(workspaceId, projectId, requestBody(run.action, run.resource)),
    onSuccess: (data: PolicySimResult, run: SimRunFor) => {
      setSimResult(data)
      setResultFor(run)
      const entry: SimHistoryEntry = {
        id: crypto.randomUUID(),
        agentId: run.agentId,
        action: run.action,
        resource: run.resource,
        customerId: run.customerId,
        userTier: run.userTier,
        result: data,
        ts: Date.now(),
      }
      setSimHistory(prev => [entry, ...prev].slice(0, SIM_HISTORY_MAX))
    },
    onError: (e: Error) => toast.error(e.message),
  })

  // ── Matrix run ──
  // Bounded fan-out: rows = actions, cols = resources, one simulate call per
  // cell (capped at MATRIX_MAX_CELLS), same principal + context throughout.
  const runMatrix = useCallback(async () => {
    if (!simAgentId || matrixActionList.length === 0 || matrixResourceList.length === 0) return
    const cappedActions = matrixActionList.slice(0, MATRIX_MAX_AXIS)
    const cappedResources = matrixResourceList.slice(0, MATRIX_MAX_AXIS)
    const truncated =
      cappedActions.length < matrixActionList.length || cappedResources.length < matrixResourceList.length
    setMatrixTruncated(truncated)
    if (truncated) {
      console.warn(
        `Matrix capped at ${MATRIX_MAX_AXIS}×${MATRIX_MAX_AXIS} — ` +
          `${matrixActionList.length}×${matrixResourceList.length} requested`,
      )
    }
    const pending: MatrixCell[] = []
    for (const action of cappedActions) for (const resource of cappedResources) pending.push({ action, resource })
    setMatrixCells(pending)
    setMatrixRunning(true)
    try {
      const settled = await Promise.all(
        pending.map(async (cell): Promise<MatrixCell> => {
          try {
            const result = await api.policies.simulate(workspaceId, projectId, requestBody(cell.action, cell.resource))
            return { ...cell, result }
          } catch (e) {
            return { ...cell, error: e instanceof Error ? e.message : "Simulation failed" }
          }
        }),
      )
      setMatrixCells(settled)
    } finally {
      setMatrixRunning(false)
    }
  }, [simAgentId, matrixActionList, matrixResourceList, workspaceId, projectId, requestBody])

  function toggleMatrixAction(id: string) {
    const list = parseAxis(matrixActions)
    setMatrixActions((list.includes(id) ? list.filter(a => a !== id) : [...list, id]).join(", "))
  }

  function handleCopyJson() {
    if (!simResult) return
    const payload = {
      agent_id: resultFor?.agentId ?? simAgentId,
      action: resultFor?.action ?? simAction,
      resource: resultFor?.resource ?? simResource,
      result: simResult,
    }
    void navigator.clipboard.writeText(JSON.stringify(payload, null, 2)).then(() => {
      setCopiedJson(true)
      if (copiedJsonTimerRef.current) clearTimeout(copiedJsonTimerRef.current)
      copiedJsonTimerRef.current = setTimeout(() => setCopiedJson(false), 2000)
    })
  }

  if (!simAgentId) {
    return (
      <div className="border border-dashed border-border px-3 py-4 text-center space-y-1">
        <p className="text-body text-fg-secondary">Select an agent to simulate.</p>
        <p className="text-meta text-fg-tertiary">
          The simulator asks whether the agent may do something and shows the verdict and the rule that decided it.
        </p>
      </div>
    )
  }

  const verdict = simResult ? verdictOf(simResult) : null
  const v = verdict ? VERDICT[verdict] : null
  const resultAgentName = resultFor ? (agentName(resultFor.agentId) ?? "This agent") : "This agent"
  // From the run that produced the result, not the live fields.
  const customerSuffix = resultFor
    ? [
        resultFor.customerId ? `customer ${resultFor.customerId}` : null,
        resultFor.userTier ? `${resultFor.userTier} tier` : null,
      ].filter(Boolean).join(", ")
    : ""

  return (
    <div className="space-y-4" data-testid="policy-simulator">
      {/* What is evaluated, plus the (deferred) draft toggle. */}
      <div className="flex items-center justify-between gap-3">
        <p className="text-meta text-fg-secondary" data-testid="simulator-scope-note">
          Tested against: <span className="font-medium text-foreground">{draftActive ? "Your draft" : "Saved policy"}</span>
        </p>
        <Tooltip>
          <TooltipTrigger
            render={
              <span className="inline-flex items-center gap-1.5" data-testid="sim-test-draft">
                <Switch
                  size="sm"
                  checked={draftActive}
                  disabled={!SIMULATE_DRAFT_SUPPORTED || !canTestDraft}
                  onCheckedChange={(checked) => setTestDraft(checked)}
                  aria-label="Test my draft"
                  data-testid="sim-test-draft-toggle"
                />
                <span className={cn("text-meta", SIMULATE_DRAFT_SUPPORTED && canTestDraft ? "text-foreground" : "text-fg-tertiary")}>
                  Test my draft
                </span>
              </span>
            }
          />
          <TooltipContent side="top">
            {SIMULATE_DRAFT_SUPPORTED ? (canTestDraft ? "Run against the text in the editor" : "Admins only") : "Coming soon"}
          </TooltipContent>
        </Tooltip>
      </div>
      {!draftActive && (
        <p className="-mt-2 text-meta text-fg-tertiary">
          Unsaved changes are not included. Save them as a draft revision to test them.
        </p>
      )}

      {/* ── The question, as a sentence ── */}
      <div className="grid grid-cols-[2rem_minmax(0,1fr)] items-center gap-x-2 gap-y-2" data-testid="sim-sentence">
        <span className="text-body text-fg-secondary">Can</span>
        <Select
          value={simAgentId}
          onValueChange={(val) => { if (typeof val === "string" && val) setSimAgentId(val) }}
          items={agentOptions}
        >
          <SelectTrigger aria-label="Agent" data-testid="sim-agent-select" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent align="start" alignItemWithTrigger={false}>
            {agentOptions.map(o => (
              <SelectItem key={o.value} value={o.value} data-testid={`sim-agent-option-${o.value}`}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {!matrixMode ? (
          <>
            <span aria-hidden />
            <Select
              value={simAction || null}
              onValueChange={(val) => { if (typeof val === "string" && val) setSimAction(val) }}
              items={actionItems}
            >
              <SelectTrigger aria-label="What the agent does" data-testid="sim-action-select" className="w-full">
                <SelectValue placeholder="do something…" />
              </SelectTrigger>
              <SelectContent align="start" alignItemWithTrigger={false} className="min-w-[16rem]">
                {ACTION_GROUPS.map(group => (
                  <SelectGroup key={group}>
                    <SelectLabel>{group}</SelectLabel>
                    {SIM_ACTIONS.filter(a => a.group === group).map(a => (
                      <SelectItem key={a.id} value={a.id} data-testid={`sim-action-option-${a.id}`}>
                        {a.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                ))}
                {isCustomAction && (
                  <SelectGroup>
                    <SelectLabel>From the raw request</SelectLabel>
                    <SelectItem value={simAction}>{simActionLabel(simAction)}</SelectItem>
                  </SelectGroup>
                )}
              </SelectContent>
            </Select>

            <Label htmlFor="sim-resource" className="text-body font-normal text-fg-secondary">on</Label>
            <Input
              id="sim-resource"
              aria-label="Resource"
              value={simResource}
              onChange={(e) => setSimResource(e.target.value)}
              placeholder={resourceHint}
              className="h-8 text-body"
            />
          </>
        ) : (
          <>
            <Label htmlFor="sim-matrix-actions" className="text-body font-normal text-fg-secondary">do</Label>
            <div className="space-y-1.5">
              <Input
                id="sim-matrix-actions"
                data-testid="sim-matrix-actions"
                aria-label="Actions (rows)"
                value={matrixActions}
                onChange={(e) => setMatrixActions(e.target.value)}
                placeholder="pick below, or type ids"
                className="h-8 text-body font-mono"
              />
              <div className="flex flex-wrap gap-1">
                {SIM_ACTIONS.map(a => {
                  const on = matrixActionList.includes(a.id)
                  return (
                    <button
                      key={a.id}
                      type="button"
                      aria-pressed={on}
                      onClick={() => toggleMatrixAction(a.id)}
                      title={a.id}
                      className={cn(
                        "text-meta px-2 py-0.5 border transition-colors cursor-pointer",
                        on
                          ? "bg-muted border-foreground/30 text-foreground"
                          : "bg-transparent border-border text-fg-secondary hover:text-foreground",
                      )}
                    >
                      {a.label}
                    </button>
                  )
                })}
              </div>
            </div>
            <Label htmlFor="sim-matrix-resources" className="text-body font-normal text-fg-secondary">on</Label>
            <Input
              id="sim-matrix-resources"
              data-testid="sim-matrix-resources"
              aria-label="Resources (columns)"
              value={matrixResources}
              onChange={(e) => setMatrixResources(e.target.value)}
              placeholder="comma list, e.g. api.stripe.com, github"
              className="h-8 text-body"
            />
          </>
        )}

        <span className="text-body text-fg-secondary">as</span>
        <div className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] items-center gap-2">
          <Input
            id="sim-customer-id"
            data-testid="sim-principal-customer-id"
            aria-label="Customer"
            list="sim-customer-options"
            value={simCustomerId}
            onChange={(e) => setSimCustomerId(e.target.value)}
            placeholder="any customer"
            className="h-8 text-body"
          />
          <datalist id="sim-customer-options">
            {customerOptions.map(o => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </datalist>
          <Input
            id="sim-user-tier"
            data-testid="sim-principal-user-tier"
            aria-label="User tier"
            list="sim-tier-options"
            value={simUserTier}
            onChange={(e) => setSimUserTier(e.target.value)}
            placeholder="any tier"
            className="h-8 text-body"
          />
          <datalist id="sim-tier-options">
            {tierOptions.map(t => (
              <option key={t} value={t} />
            ))}
          </datalist>
          <span aria-hidden className="text-body text-fg-secondary">?</span>
        </div>
      </div>

      {!matrixMode ? (
        <Button
          onClick={() =>
            simulate.mutate({
              agentId: simAgentId,
              action: simAction,
              resource: simResource,
              customerId: simCustomerId.trim(),
              userTier: simUserTier.trim(),
              draft: draftActive,
            })
          }
          disabled={simulate.isPending || !simAgentId || !simAction || !simResource}
          className={RUN_BUTTON_CLASS}
          size="sm"
        >
          {simulate.isPending ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : <Play className="h-3.5 w-3.5 mr-1.5" />}
          Run simulation
        </Button>
      ) : (
        <>
          {matrixWouldTruncate && (
            <p className="text-body text-[color:var(--status-warn-fg)] flex items-start gap-1.5">
              <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-px" aria-hidden />
              The grid is capped at {MATRIX_MAX_AXIS}×{MATRIX_MAX_AXIS} ({MATRIX_MAX_CELLS} cells). Only the first{" "}
              {MATRIX_MAX_AXIS} of each list will run.
            </p>
          )}
          <Button
            onClick={() => void runMatrix()}
            disabled={matrixRunning || !simAgentId || matrixActionList.length === 0 || matrixResourceList.length === 0}
            className={RUN_BUTTON_CLASS}
            size="sm"
          >
            {matrixRunning ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" /> : <Grid3x3 className="h-3.5 w-3.5 mr-1.5" />}
            Run matrix
            {matrixActionList.length > 0 && matrixResourceList.length > 0 && (
              <span className="ml-1.5 tabular-nums">
                ({Math.min(matrixActionList.length, MATRIX_MAX_AXIS)}×{Math.min(matrixResourceList.length, MATRIX_MAX_AXIS)})
              </span>
            )}
          </Button>
          {matrixCells.length > 0 && (
            <MatrixGrid
              cells={matrixCells}
              actions={Array.from(new Set(matrixCells.map(c => c.action)))}
              resources={Array.from(new Set(matrixCells.map(c => c.resource)))}
              running={matrixRunning}
              truncated={matrixTruncated}
            />
          )}
        </>
      )}

      {/* ── Verdict ── */}
      {simResult && v && verdict && (
        <div
          data-testid="sim-verdict"
          data-verdict={verdict}
          className="border border-border bg-muted/20 p-4 space-y-3"
        >
          <div className="flex items-start gap-2">
            <StatusBadge
              intent={v.intent}
              label={v.label}
              size="md"
              testId="sim-verdict-badge"
              className="h-8 px-3 text-body [&_svg]:size-4"
            />
            <span className="flex-1" />
            <Tooltip>
              <TooltipTrigger
                render={
                  <button
                    type="button"
                    onClick={handleCopyJson}
                    aria-label="Copy result as JSON"
                    className="flex items-center justify-center size-7 text-muted-foreground hover:text-foreground hover:bg-muted/60 transition-colors cursor-pointer"
                  >
                    {copiedJson ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                  </button>
                }
              />
              <TooltipContent side="top">Copy result as JSON</TooltipContent>
            </Tooltip>
          </div>
          <p className="text-body text-foreground" data-testid="sim-verdict-sentence">
            <span className="font-semibold">{v.headline}</span>
            {resultFor && (
              <>
                {" — "}
                {resultAgentName} {verdict === "blocked" ? "can't" : "can"} {lowerFirst(simActionLabel(resultFor.action))} on{" "}
                <span className="font-mono">{resultFor.resource}</span>
                {verdict === "approval" ? " once a person approves it" : ""}
                {customerSuffix ? ` (as ${customerSuffix})` : ""}.
              </>
            )}
          </p>
          <div className="space-y-1.5 border-t border-border pt-3">
            <div className="flex items-start gap-2">
              <span className="text-body text-fg-tertiary w-16 shrink-0 pt-px">Why</span>
              <span className="text-body text-foreground break-words" data-testid="sim-verdict-rule">
                {describeMatch(simResult, resultFor?.draft ? draftText : savedPolicyText)}
              </span>
            </div>
            {simResult.rule_id && (
              <div className="flex items-start gap-2">
                <span className="text-body text-fg-tertiary w-16 shrink-0 pt-px">Rule ID</span>
                <code className="text-body font-mono text-fg-secondary break-all">{simResult.rule_id}</code>
              </div>
            )}
            {simResult.reason && (
              <div className="flex items-start gap-2">
                <span className="text-body text-fg-tertiary w-16 shrink-0 pt-px">Reason</span>
                <span data-testid="sim-result-reason" className="text-body text-fg-secondary break-words">
                  {simResult.reason}
                </span>
              </div>
            )}
            {(simResult.advice?.length ?? 0) > 0 && (
              <div className="flex items-start gap-2">
                <span className="text-body text-fg-tertiary w-16 shrink-0 pt-px">Advice</span>
                <div className="flex flex-wrap gap-1" data-testid="sim-result-advice">
                  {simResult.advice?.map((a, i) => (
                    <code
                      key={`${a}-${i}`}
                      className="text-body font-mono text-fg-secondary border border-border px-1.5 py-0.5 leading-none break-all"
                    >
                      {a}
                    </code>
                  ))}
                </div>
              </div>
            )}
            <p className="text-meta text-fg-tertiary">
              Tested against: {resultFor?.draft ? "Your draft" : "Saved policy"}
            </p>
          </div>
        </div>
      )}

      {/* ── Edit raw request ── keeps the original fields: the raw action
          id with its quick picks, capabilities and the body that is sent. */}
      <details className="group border border-border" data-testid="sim-raw-request">
        <summary className="flex cursor-pointer list-none items-center gap-1.5 px-2.5 py-2 text-body font-medium text-fg-secondary hover:text-foreground [&::-webkit-details-marker]:hidden">
          <SlidersHorizontal className="size-3.5" aria-hidden />
          Edit raw request
          <ChevronDown className="ml-auto size-3.5 transition-transform group-open:rotate-180" aria-hidden />
        </summary>
        <div className="space-y-3 border-t border-border px-2.5 py-3">
          <div className="space-y-1.5">
            <Label htmlFor="sim-action" className="text-body font-medium">Action</Label>
            <Input
              id="sim-action"
              value={simAction}
              onChange={(e) => setSimAction(e.target.value)}
              placeholder="e.g. http.get, tool:read, mcp.tool.call"
              className="h-8 text-body font-mono"
            />
            <div className="flex flex-wrap gap-1 pt-0.5">
              {SIM_ACTIONS.map(a => (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => setSimAction(a.id)}
                  title={a.label}
                  className={cn(
                    "text-body font-mono px-2 py-0.5 border transition-colors cursor-pointer",
                    simAction === a.id
                      ? "bg-muted border-foreground/30 text-foreground"
                      : "bg-transparent border-border text-fg-secondary hover:text-foreground",
                  )}
                >
                  {a.id}
                </button>
              ))}
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="sim-capabilities" className="text-body font-medium">Capabilities</Label>
            <Input
              id="sim-capabilities"
              data-testid="sim-principal-capabilities"
              value={simCapabilities}
              onChange={(e) => setSimCapabilities(e.target.value)}
              placeholder="comma list, e.g. cap.http, cap.mcp"
              className="h-8 text-body font-mono"
            />
            {capabilitiesList.length > 0 && (
              <div className="flex flex-wrap gap-1 pt-0.5">
                {capabilitiesList.map(c => (
                  <Badge key={c} variant="outline" className="text-body font-mono h-4 px-1.5 leading-none text-fg-secondary">
                    {c}
                  </Badge>
                ))}
              </div>
            )}
          </div>
          <div className="space-y-1">
            <p className="text-meta text-fg-tertiary">Request body</p>
            <pre className="max-h-48 overflow-auto border border-border bg-muted/20 p-2 font-mono text-meta text-fg-secondary" data-testid="sim-raw-preview">
              {rawPreview}
            </pre>
          </div>
        </div>
      </details>

      {/* ── Matrix mode ── */}
      <div className="flex items-center justify-between gap-3 border border-border px-2.5 py-1.5">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <Grid3x3 className="h-3 w-3 text-fg-tertiary" aria-hidden />
            <span className="text-body font-medium">Matrix mode</span>
          </div>
          <p className="text-meta text-fg-tertiary">Test several actions × resources at once.</p>
        </div>
        <button
          type="button"
          data-testid="sim-matrix-toggle"
          role="switch"
          aria-checked={matrixMode}
          aria-label="Matrix mode"
          onClick={() => setMatrixMode(m => !m)}
          className={cn(
            "shrink-0 text-body font-medium px-2 py-0.5 border transition-colors cursor-pointer",
            matrixMode ? "bg-primary/10 border-primary/30 text-primary" : "bg-muted border-border text-muted-foreground hover:text-foreground",
          )}
        >
          {matrixMode ? "On" : "Off"}
        </button>
      </div>

      {/* ── History ── */}
      {simHistory.length > 0 && (
        <div className="border border-border overflow-hidden">
          <button
            type="button"
            onClick={() => setShowHistory(h => !h)}
            className="w-full flex items-center gap-2 px-3 py-2 bg-muted/30 hover:bg-muted/50 transition-colors text-left cursor-pointer"
          >
            <History className="h-3 w-3 text-muted-foreground" aria-hidden />
            <span className="text-body font-medium text-fg-secondary flex-1">History ({simHistory.length})</span>
            {showHistory ? <ChevronUp className="h-3 w-3 text-muted-foreground" /> : <ChevronDown className="h-3 w-3 text-muted-foreground" />}
          </button>
          {showHistory && (
            <div className="divide-y divide-border/30">
              {simHistory.map(entry => {
                const entryAgent = agents.find(a => a.agent_id === entry.agentId)
                const ev = VERDICT[verdictOf(entry.result)]
                return (
                  <button
                    key={entry.id}
                    type="button"
                    onClick={() => {
                      // Still restore action/resource/result for a deleted agent.
                      if (!entryAgent) {
                        toast.warning("Agent no longer registered — select a current agent to re-run")
                      } else {
                        setSimAgentId(entry.agentId)
                      }
                      setSimAction(entry.action)
                      setSimResource(entry.resource)
                      setSimCustomerId(entry.customerId)
                      setSimUserTier(entry.userTier)
                      setSimResult(entry.result)
                      setResultFor({
                        agentId: entry.agentId,
                        action: entry.action,
                        resource: entry.resource,
                        customerId: entry.customerId,
                        userTier: entry.userTier,
                        draft: false,
                      })
                    }}
                    className="w-full flex items-center gap-2.5 px-3 py-2 hover:bg-muted/30 transition-colors text-left cursor-pointer"
                  >
                    <StatusBadge intent={ev.intent} label={ev.label} variant="dot" />
                    <div className="flex-1 min-w-0">
                      <span className="text-body text-foreground truncate block">
                        {simActionLabel(entry.action)} on <span className="font-mono">{entry.resource}</span>
                      </span>
                      <span className="text-meta text-fg-tertiary truncate block">
                        {entryAgent ? entryAgent.name : <span className="text-[color:var(--status-warn-fg)]">Agent deleted</span>}
                      </span>
                    </div>
                    <span className="text-meta text-fg-tertiary flex items-center gap-0.5 shrink-0">
                      <Clock className="h-2.5 w-2.5" aria-hidden />
                      {formatTs(entry.ts)}
                    </span>
                  </button>
                )
              })}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
