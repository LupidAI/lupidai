"use client"
/**
 * Bulk import for Cedar policies.
 *
 * Accepts YAML / JSON / CSV. Each row names an agent (by **name or UUID**)
 * and carries a Cedar policy string. Uses per-row `PUT /policies/raw/:agent_id`
 * (there is no batch policy endpoint) and reports live per-row success /
 * failure.
 *
 * UX-45 / UX-13 (W4-T6): rows resolve against the agents list (unknown names
 * are flagged), every row shows whether it creates a policy or replaces an
 * existing one (with an expandable before/after), and Apply goes through
 * `ConfirmActionDialog` listing the agents whose policies are overwritten.
 *
 * Parsers are dynamically imported so they only load when an operator
 * opens this page.
 */

import { Fragment, useState, useMemo, useCallback, useRef } from "react"
import Link from "next/link"
import { useQuery, useQueries, useMutation } from "@tanstack/react-query"
import { toast } from "sonner"
import { z } from "zod"
import {
  ArrowLeft, Upload, FileCode2, CheckCircle2, XCircle,
  AlertCircle, Loader2, Download, ChevronRight, RefreshCw,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { PermissionGate } from "@/components/permission-gate"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { api } from "@/lib/api"
import type { Agent } from "@/lib/types"
import { cn } from "@/lib/utils"
import { useProjectContext } from "@/contexts/project-context"
import { isProposalOutcome } from "@/hooks/use-proposal-outcome-toast"

// ─── Cedar syntax sniff (same heuristic as policies/page.tsx) ───────────────
function validateCedar(text: string): string | null {
  const trimmed = text.trim()
  if (!trimmed) return "policy text is empty"
  if (!/(permit|forbid)\s*\(/.test(trimmed)) {
    return "policy must contain at least one permit() or forbid() statement"
  }
  let depth = 0
  for (const ch of trimmed) {
    if (ch === "(") depth++
    if (ch === ")") depth--
    if (depth < 0) return "mismatched closing parenthesis"
  }
  if (depth !== 0) return "unclosed parenthesis"
  return null
}

// ─── Parsing ────────────────────────────────────────────────────────────────

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const policyRowSchema = z.object({
  agent: z.string().trim().min(1, "agent (name or ID) is required"),
  cedar: z.string().trim().min(1, "cedar is required"),
})

type ParsedRow = {
  /** The agent reference exactly as written in the file (name or UUID). */
  agentRef: string
  /** Resolved agent UUID. Empty until `resolveRows` matches the reference. */
  agentId: string
  cedar: string
  /** Null when the row passed schema + cedar-syntax checks. */
  error: string | null
}

// Accepts camelCase (agentId / policy) and snake_case (agent_id / cedar), plus
// the friendlier `agent` / `agent_name` / `name` spellings for name rows.
function normaliseRow(raw: Record<string, unknown>): { agent: string; cedar: string } {
  const agent = String(
    raw.agent_id ?? raw.agentId ?? raw.agent ?? raw.agent_name ?? raw.agentName ?? raw.name ?? raw.id ?? "",
  ).trim()
  const cedar = String(
    raw.cedar ?? raw.policy ?? raw.cedar_text ?? raw.policy_text ?? "",
  )
  return { agent, cedar }
}

function validateRow(raw: Record<string, unknown>): ParsedRow {
  const normalised = normaliseRow(raw)
  const parsed = policyRowSchema.safeParse(normalised)
  if (!parsed.success) {
    return {
      agentRef: normalised.agent,
      agentId: "",
      cedar: normalised.cedar,
      error: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
    }
  }
  const cedarError = validateCedar(parsed.data.cedar)
  if (cedarError) {
    return { agentRef: parsed.data.agent, agentId: "", cedar: parsed.data.cedar, error: cedarError }
  }
  return { agentRef: parsed.data.agent, agentId: "", cedar: parsed.data.cedar, error: null }
}

type ParseResult =
  | { ok: true; rows: ParsedRow[] }
  | { ok: false; error: string }

async function parseFile(filename: string, text: string): Promise<ParseResult> {
  const lower = filename.toLowerCase()
  try {
    if (lower.endsWith(".json")) {
      return shapeRows(JSON.parse(text) as unknown)
    }
    if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
      const yaml = await import("js-yaml")
      return shapeRows(yaml.load(text) as unknown)
    }
    if (lower.endsWith(".csv")) {
      const Papa = (await import("papaparse")).default
      const result = Papa.parse<Record<string, unknown>>(text, {
        header: true,
        skipEmptyLines: true,
        transformHeader: (h: string) => h.trim(),
      })
      if (result.errors.length > 0) {
        return { ok: false, error: `CSV parse error: ${result.errors[0].message}` }
      }
      return shapeRows(result.data)
    }
    return { ok: false, error: `Unsupported file extension: ${filename}` }
  } catch (e) {
    return { ok: false, error: `Parse failed: ${(e as Error).message}` }
  }
}

function shapeRows(parsed: unknown): ParseResult {
  let rows: unknown[] = []
  if (Array.isArray(parsed)) {
    rows = parsed
  } else if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>
    if (Array.isArray(obj.policies)) rows = obj.policies
    else {
      // Map shape: { "<agent name or id>": "<cedar>", … }
      const entries = Object.entries(obj)
      if (entries.every(([, v]) => typeof v === "string")) {
        rows = entries.map(([agent, cedar]) => ({ agent, cedar }))
      }
    }
  }
  if (rows.length === 0) {
    return {
      ok: false,
      error:
        "No rows found. Expected a top-level array, a `policies` array, or a map of `{agent: cedar}`.",
    }
  }
  const parsedRows = rows.map((r) => validateRow((r ?? {}) as Record<string, unknown>))
  return { ok: true, rows: parsedRows }
}

// ─── Agent resolution ───────────────────────────────────────────────────────

/** Where the workspace agents list is, from the resolver's point of view. */
type AgentsState = "pending" | "error" | "ready"

type ResolvedRow = ParsedRow & {
  /**
   * True while the agents list is still loading, so the row can't be
   * resolved yet. Such rows are never valid: they show "Resolving…" and
   * Apply stays disabled until they settle.
   */
  resolving: boolean
}

/**
 * Resolve each row's `agentRef` (name or UUID) against the known agents.
 * UUIDs must match an agent id; names match case-insensitively and must be
 * unambiguous. Rows that already failed parsing are left untouched.
 *
 * Pure in its inputs, so the page derives it with `useMemo` and rows are
 * re-resolved the moment the agents list arrives (a file chosen before the
 * list loaded used to pass every name row through with an empty agentId).
 *
 *  - `pending`: nothing can be verified yet → every row is `resolving`.
 *  - `error`:   name rows are flagged (there is nothing to match them
 *               against); UUID rows pass through as written — the server
 *               is the final authority on whether the id exists.
 *  - `ready`:   full resolution. A valid row always has a non-empty agentId.
 */
function resolveRows(
  rows: ParsedRow[],
  agents: ReadonlyArray<Pick<Agent, "agent_id" | "name">>,
  state: AgentsState,
): ResolvedRow[] {
  if (state === "pending") {
    return rows.map((r) => ({ ...r, agentId: "", resolving: !r.error }))
  }
  if (state === "error") {
    return rows.map((r) => {
      if (r.error) return { ...r, agentId: "", resolving: false }
      const ref = r.agentRef.trim()
      if (UUID_RE.test(ref)) return { ...r, agentId: ref.toLowerCase(), resolving: false }
      return {
        ...r,
        agentId: "",
        resolving: false,
        error: `Couldn't load the agent list to resolve "${ref}" — retry, or use the agent ID`,
      }
    })
  }
  const byId = new Map(agents.map((a) => [a.agent_id.toLowerCase(), a]))
  const byName = new Map<string, Agent["agent_id"][]>()
  for (const a of agents) {
    const key = a.name.trim().toLowerCase()
    byName.set(key, [...(byName.get(key) ?? []), a.agent_id])
  }
  return rows.map((r) => {
    if (r.error) return { ...r, agentId: "", resolving: false }
    const ref = r.agentRef.trim()
    if (UUID_RE.test(ref)) {
      const hit = byId.get(ref.toLowerCase())
      return hit
        ? { ...r, agentId: hit.agent_id, resolving: false }
        : { ...r, agentId: "", resolving: false, error: `No agent with ID ${ref.slice(0, 8)}… in this workspace` }
    }
    const ids = byName.get(ref.toLowerCase()) ?? []
    if (ids.length === 1) return { ...r, agentId: ids[0], resolving: false }
    if (ids.length > 1) {
      return {
        ...r,
        agentId: "",
        resolving: false,
        error: `"${ref}" matches ${ids.length} agents — use the agent ID instead`,
      }
    }
    return {
      ...r,
      agentId: "",
      resolving: false,
      error: `Unknown agent "${ref}" — check the name or use the agent ID`,
    }
  })
}

function countLines(text: string | null | undefined): number {
  if (!text) return 0
  const trimmed = text.replace(/\s+$/, "")
  return trimmed ? trimmed.split("\n").length : 0
}

// ─── Page ───────────────────────────────────────────────────────────────────

type RowStatus = "pending" | "running" | "success" | "failed"
/** Per-row apply outcome, keyed by row index (two rows may share an agent). */
type RowRuntime = { status: RowStatus; runtimeError?: string }

interface RowState extends ResolvedRow {
  /** Position in the uploaded file — the key for runtime status. */
  index: number
  status: RowStatus
  runtimeError?: string
}

const STATUS_LABEL: Record<RowStatus, string> = {
  pending: "Ready",
  running: "Applying…",
  success: "Applied",
  failed: "Failed",
}

/** What we know about an agent's current policy before the import runs. */
type CurrentPolicy =
  | { state: "checking"; policy: null }
  | { state: "error"; policy: null }
  | { state: "loaded"; policy: string | null }

function PoliciesImportPageInner() {
  const { project } = useProjectContext()
  const [file, setFile] = useState<File | null>(null)
  const [parseError, setParseError] = useState<string | null>(null)
  // The file as parsed — resolution against the agents list is *derived*
  // below, so rows re-resolve whenever the list arrives or changes.
  const [parsedRows, setParsedRows] = useState<ParsedRow[]>([])
  const [runtime, setRuntime] = useState<Record<number, RowRuntime>>({})
  const [running, setRunning] = useState(false)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set())
  const fileInputRef = useRef<HTMLInputElement>(null)

  const base = `/workspaces/${project.workspace_id}/projects/${project.project_id}`

  // Agents list for resolving names and IDs. The file format names an agent
  // per row; rows for agents outside this project are still rejected
  // server-side (the raw-policy write is project-scoped).
  const agentsQuery = useQuery({
    queryKey: ["agents", project.workspace_id],
    queryFn: () => api.workspaces.agents.list(project.workspace_id, { limit: 500 }),
  })
  const agentsData = agentsQuery.data
  const agents = useMemo<Agent[]>(() => agentsData?.agents ?? [], [agentsData])
  const agentById = useMemo(() => new Map(agents.map((a) => [a.agent_id, a])), [agents])
  const agentsState: AgentsState = agentsQuery.isPending
    ? "pending"
    : agentsQuery.isError
      ? "error"
      : "ready"

  const handleFile = useCallback(async (f: File) => {
    setFile(f)
    setParseError(null)
    setParsedRows([])
    setRuntime({})
    setExpanded(new Set())
    const text = await f.text()
    const result = await parseFile(f.name, text)
    if (!result.ok) {
      setParseError(result.error)
      return
    }
    setParsedRows(result.rows)
  }, [])

  const onDrop = useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      e.preventDefault()
      const f = e.dataTransfer.files[0]
      if (f) void handleFile(f)
    },
    [handleFile],
  )

  const rows = useMemo<RowState[]>(
    () =>
      resolveRows(parsedRows, agents, agentsState).map((r, index) => ({
        ...r,
        index,
        status: runtime[index]?.status ?? "pending",
        runtimeError: runtime[index]?.runtimeError,
      })),
    [parsedRows, agents, agentsState, runtime],
  )

  // A row is valid only once it has resolved to a concrete agent id. Rows
  // still resolving are neither valid nor "with problems".
  const validRows = useMemo(
    () => rows.filter((r) => !r.error && !r.resolving && r.agentId !== ""),
    [rows],
  )
  const resolvingCount = useMemo(() => rows.filter((r) => r.resolving).length, [rows])
  const invalidCount = rows.length - validRows.length - resolvingCount

  // Current policy per resolved agent, so each row can say "New" or
  // "Replaces existing (N lines)" and show the before/after.
  const resolvedIds = useMemo(
    () => Array.from(new Set(validRows.map((r) => r.agentId))),
    [validRows],
  )
  const currentPolicies = useQueries({
    queries: resolvedIds.map((agentId) => ({
      queryKey: ["policy", agentId],
      queryFn: () => api.policies.getForAgent(agentId),
      staleTime: 30_000,
      retry: false,
    })),
  })
  const currentByAgent = useMemo(() => {
    const map = new Map<string, CurrentPolicy>()
    resolvedIds.forEach((id, i) => {
      const q = currentPolicies[i]
      if (!q || q.isPending) map.set(id, { state: "checking", policy: null })
      else if (q.isError) map.set(id, { state: "error", policy: null })
      else map.set(id, { state: "loaded", policy: q.data?.policy ?? null })
    })
    return map
  }, [resolvedIds, currentPolicies])

  // Overwrite detection must fail *closed*: a lookup that errored is not
  // "new" — it may well replace an existing policy, and the dialog says so.
  const replacedRows = useMemo(
    () => validRows.filter((r) => countLines(currentByAgent.get(r.agentId)?.policy) > 0),
    [validRows, currentByAgent],
  )
  const uncheckedRows = useMemo(
    () => validRows.filter((r) => currentByAgent.get(r.agentId)?.state === "error"),
    [validRows, currentByAgent],
  )
  const checkingCount = useMemo(
    () => validRows.filter((r) => (currentByAgent.get(r.agentId)?.state ?? "checking") === "checking").length,
    [validRows, currentByAgent],
  )
  const newCount = validRows.length - replacedRows.length - uncheckedRows.length
  // Apply waits until every row has resolved and every current-policy
  // lookup has settled, so the confirm dialog never under-reports.
  const settling = agentsState === "pending" || resolvingCount > 0 || checkingCount > 0

  const importMutation = useMutation({
    mutationFn: async () => {
      if (validRows.length === 0) throw new Error("No valid rows to import")
      setRunning(true)
      setRuntime({})

      let applied = 0
      let queued = 0
      let failed = 0
      const setRow = (index: number, next: RowRuntime) =>
        setRuntime((prev) => ({ ...prev, [index]: next }))
      // Sequential project-scoped raw write — each row flips as it
      // resolves. The endpoint routes through the change-review flow,
      // so a write either applies live or is queued awaiting approval.
      for (const row of validRows) {
        setRow(row.index, { status: "running" })
        try {
          const raw = await api.policies.updateForProject(
            project.workspace_id,
            project.project_id,
            row.agentId,
            row.cedar,
          )
          const isQueued =
            isProposalOutcome(raw) && raw.outcome === "queued_awaiting_approval"
          setRow(row.index, { status: "success" })
          if (isQueued) queued += 1
          else applied += 1
        } catch (e) {
          const msg = (e as Error).message
          setRow(row.index, { status: "failed", runtimeError: msg })
          failed += 1
        }
      }
      return { applied, queued, failed }
    },
    onSuccess: ({ applied, queued, failed }) => {
      setRunning(false)
      // Distinguish fast-apply from approval-gated outcomes (mirrors the
      // builder's handleProposalOutcome split). The bulk loop aggregates
      // per-row outcomes rather than toasting once per row.
      const parts: string[] = []
      if (applied > 0) parts.push(`${applied} applied`)
      if (queued > 0) parts.push(`${queued} submitted for approval`)
      const summary = parts.join(", ")
      if (failed > 0) {
        toast.error(`${summary || "0 applied"}, ${failed} failed`)
      } else if (queued > 0 && applied === 0) {
        toast.info(summary)
      } else {
        toast.success(summary)
      }
    },
    onError: (e: Error) => {
      setRunning(false)
      toast.error(e.message)
    },
  })

  const successCount = rows.filter((r) => r.status === "success").length
  const failCount = rows.filter((r) => r.status === "failed").length
  const busy = running || importMutation.isPending

  const toggleExpanded = (i: number) =>
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(i)) next.delete(i)
      else next.add(i)
      return next
    })

  const agentLabel = (r: ParsedRow) => agentById.get(r.agentId)?.name ?? r.agentRef

  const consequence: React.ReactNode[] = []
  if (replacedRows.length > 0) {
    consequence.push(
      <span key="replaced">
        Existing policies are <strong className="font-semibold text-foreground">replaced</strong> for{" "}
        {replacedRows.length} agent{replacedRows.length === 1 ? "" : "s"}:{" "}
        <span data-testid="policies-import-confirm-overwrites">
          {replacedRows.map((r, i) => (
            <span key={`${r.agentId}-${i}`}>
              {i > 0 && ", "}
              <span className="font-medium text-foreground">{agentLabel(r)}</span>
            </span>
          ))}
        </span>
        . Their current rules are gone once this is applied.
      </span>,
    )
  }
  if (uncheckedRows.length > 0) {
    consequence.push(
      <span key="unchecked">
        The current policy couldn&apos;t be checked for {uncheckedRows.length} agent
        {uncheckedRows.length === 1 ? "" : "s"}:{" "}
        <span data-testid="policies-import-confirm-unchecked">
          {uncheckedRows.map((r, i) => (
            <span key={`${r.agentId}-${i}`}>
              {i > 0 && ", "}
              <span className="font-medium text-foreground">{agentLabel(r)}</span>
            </span>
          ))}
        </span>
        . Treat {uncheckedRows.length === 1 ? "it" : "them"} as{" "}
        <strong className="font-semibold text-foreground">possibly replaced</strong> — any existing rules
        are gone once this is applied.
      </span>,
    )
  }
  if (newCount > 0) {
    consequence.push(
      <span key="new">
        {newCount} agent{newCount === 1 ? "" : "s"} get{newCount === 1 ? "s" : ""} a policy for the first time.
      </span>,
    )
  }
  const possiblyReplaced = replacedRows.length + uncheckedRows.length
  consequence.push(
    <span key="rollout">
      Each change is reviewed like any other policy change: it applies now or waits for approval,
      and the policy reloads as soon as it applies.
    </span>,
  )

  return (
    <PermissionGate
      minRole="admin"
      fallback={
        <div className="flex items-center justify-center py-24">
          <p className="text-sm text-muted-foreground">
            Bulk policy import requires Admin or higher.
          </p>
        </div>
      }
    >
      <div className="space-y-5" data-testid="policies-import-page">
        <PageHeader
          icon={ENTITY_ICONS.policy}
          eyebrow={
            <Link
              href={`${base}/policies`}
              className="inline-flex items-center gap-1 text-fg-secondary hover:text-foreground transition-colors"
              data-testid="policies-import-back"
            >
              <ArrowLeft className="size-3.5" aria-hidden /> Policies
            </Link>
          }
          title="Bulk import policies"
          description="Upload a file to set policies for several agents at once. Existing policies for those agents are replaced."
          secondaryActions={
            <Button
              variant="outline"
              size="sm"
              className="gap-1.5"
              nativeButton={false}
              render={<a href="/samples/policies.example.yaml" download />}
            >
              <Download className="h-3.5 w-3.5" />
              Sample YAML
            </Button>
          }
          testId="policies-import-header"
        />

        {/* ── Upload ──────────────────────────────────────────────────── */}
        <SectionCard
          title="Upload file"
          description={
            <>
              YAML, JSON or CSV. Each row needs an{" "}
              <code className="font-mono text-foreground">agent</code> (name or ID) and{" "}
              <code className="font-mono text-foreground">cedar</code> (policy text).
              Rows naming an unknown agent are flagged before anything is applied.
            </>
          }
          testId="policies-import-upload"
        >
          <div
            onDrop={onDrop}
            onDragOver={(e) => e.preventDefault()}
            className="border-2 border-dashed border-border rounded-lg p-6 text-center hover:border-border/80 transition-colors"
          >
            <Upload className="h-8 w-8 text-muted-foreground mx-auto mb-2" />
            <p className="text-sm mb-2">
              {file ? (
                <span className="font-mono text-foreground">{file.name}</span>
              ) : (
                "Drop a file here or click to browse"
              )}
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept=".yaml,.yml,.json,.csv"
              className="hidden"
              data-testid="policies-import-file-input"
              onChange={(e) => {
                const f = e.target.files?.[0]
                if (f) void handleFile(f)
              }}
            />
            <Button
              size="sm"
              variant="outline"
              onClick={() => fileInputRef.current?.click()}
            >
              Browse files…
            </Button>
          </div>
          {parseError && (
            <div
              role="alert"
              data-testid="policies-import-parse-error"
              className="mt-3 flex items-start gap-2 rounded border border-[var(--status-danger-border)] bg-[var(--status-danger-bg)] px-3 py-2 text-[var(--status-danger-fg)]"
            >
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span className="text-xs">{parseError}</span>
            </div>
          )}
        </SectionCard>

        {/* ── Preview + Apply ─────────────────────────────────────────── */}
        {rows.length > 0 && (
          <SectionCard
            title={`Preview (${rows.length} row${rows.length === 1 ? "" : "s"})`}
            description={
              <>
                <span data-testid="policies-import-summary">
                  {resolvingCount > 0 ? (
                    <>Resolving {resolvingCount} agent{resolvingCount === 1 ? "" : "s"}… · </>
                  ) : null}
                  {validRows.length} ready · {invalidCount} with problems
                  {replacedRows.length > 0 && (
                    <> · <span className="text-[var(--status-warn-fg)]">{replacedRows.length} replace an existing policy</span></>
                  )}
                  {uncheckedRows.length > 0 && (
                    <> · <span className="text-[var(--status-warn-fg)]">{uncheckedRows.length} couldn&apos;t be checked</span></>
                  )}
                  {resolvingCount === 0 && checkingCount > 0 && (
                    <> · <span className="text-fg-tertiary">checking current policies…</span></>
                  )}
                </span>
                {agentsState === "error" && (
                  // §2.10: the name rows tell the operator to retry — give them
                  // the control. Rows re-resolve through the `rows` memo once the
                  // refetch succeeds; choosing the file again doesn't refetch.
                  <span className="ml-2 inline-flex items-center gap-1.5 align-middle">
                    <span className="text-[var(--status-danger-fg)]">Couldn&apos;t load the agent list.</span>
                    <Button
                      size="xs"
                      variant="outline"
                      data-testid="policies-import-agents-retry"
                      onClick={() => void agentsQuery.refetch()}
                      disabled={agentsQuery.isFetching}
                      className="gap-1"
                    >
                      {agentsQuery.isFetching ? (
                        <Loader2 className="h-3 w-3 animate-spin" aria-hidden />
                      ) : (
                        <RefreshCw className="h-3 w-3" aria-hidden />
                      )}
                      Retry
                    </Button>
                  </span>
                )}
              </>
            }
            actions={
              <Button
                size="sm"
                data-testid="policies-import-apply"
                data-settling={settling ? "true" : "false"}
                onClick={() => setConfirmOpen(true)}
                disabled={validRows.length === 0 || busy || settling}
                className="gap-1.5"
              >
                {busy || settling ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Upload className="h-3.5 w-3.5" />
                )}
                Apply {validRows.length} polic{validRows.length === 1 ? "y" : "ies"}…
              </Button>
            }
            testId="policies-import-preview"
            contentClassName="p-0"
          >
            {(successCount > 0 || failCount > 0) && (
              <div className="flex gap-2 px-4 pt-3">
                {successCount > 0 && (
                  <Badge variant="ok">{successCount} applied</Badge>
                )}
                {failCount > 0 && (
                  <Badge variant="danger">{failCount} failed</Badge>
                )}
              </div>
            )}
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead className="text-xs">Agent</TableHead>
                  <TableHead className="text-xs">Change</TableHead>
                  <TableHead className="text-xs">Policy size</TableHead>
                  <TableHead className="text-xs text-right">Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r, i) => {
                  const matched = agentById.get(r.agentId)
                  const current = r.agentId ? currentByAgent.get(r.agentId) : undefined
                  const beforeLines = countLines(current?.policy)
                  const replaces = !r.error && beforeLines > 0
                  const unchecked = !r.error && current?.state === "error"
                  const isOpen = expanded.has(i)
                  const canExpand = !r.error && current?.state === "loaded"
                  return (
                    <Fragment key={`${r.agentRef}-${i}`}>
                      <TableRow
                        data-testid={`policies-import-row-${i}`}
                        data-replaces={replaces ? "true" : "false"}
                        statusIntent={r.error || r.status === "failed" ? "danger" : r.status === "success" ? "ok" : undefined}
                      >
                        <TableCell>
                          {r.error ? (
                            <XCircle className="h-3.5 w-3.5 text-[var(--status-danger-fg)]" />
                          ) : r.status === "success" ? (
                            <CheckCircle2 className="h-3.5 w-3.5 text-[var(--status-ok-fg)]" />
                          ) : r.status === "failed" ? (
                            <XCircle className="h-3.5 w-3.5 text-[var(--status-danger-fg)]" />
                          ) : r.status === "running" ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />
                          ) : (
                            <FileCode2 className="h-3.5 w-3.5 text-fg-tertiary" />
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="flex flex-col gap-0.5">
                            <span className="font-medium">
                              {matched?.name ?? (r.agentRef || "(no agent)")}
                            </span>
                            {r.agentId && (
                              <span className="font-mono text-meta text-fg-tertiary">
                                {r.agentId.slice(0, 8)}…
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs">
                          {r.error ? (
                            <span className="text-fg-tertiary">—</span>
                          ) : r.resolving ? (
                            <span className="text-fg-tertiary">Resolving…</span>
                          ) : unchecked ? (
                            <Badge variant="warn" data-testid={`policies-import-row-${i}-unchecked`}>
                              Couldn&apos;t check current policy
                            </Badge>
                          ) : current?.state !== "loaded" ? (
                            <span className="text-fg-tertiary">Checking…</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => toggleExpanded(i)}
                              aria-expanded={isOpen}
                              disabled={!canExpand}
                              data-testid={`policies-import-row-${i}-toggle`}
                              className="inline-flex items-center gap-1 text-left disabled:cursor-default"
                            >
                              <ChevronRight
                                className={cn("size-3.5 text-fg-tertiary transition-transform", isOpen && "rotate-90")}
                                aria-hidden
                              />
                              {replaces ? (
                                <Badge variant="warn" data-testid={`policies-import-row-${i}-replaces`}>
                                  Replaces existing ({beforeLines} line{beforeLines === 1 ? "" : "s"})
                                </Badge>
                              ) : (
                                <Badge variant="neutral">New policy</Badge>
                              )}
                            </button>
                          )}
                        </TableCell>
                        <TableCell className="text-xs tabular-nums text-muted-foreground">
                          {countLines(r.cedar)} line{countLines(r.cedar) === 1 ? "" : "s"}
                        </TableCell>
                        <TableCell className="text-right">
                          {r.error ? (
                            <span className="text-body text-[var(--status-danger-fg)]">{r.error}</span>
                          ) : r.runtimeError ? (
                            <span className="text-body text-[var(--status-danger-fg)]">{r.runtimeError}</span>
                          ) : r.resolving ? (
                            <span className="text-body text-muted-foreground">Resolving…</span>
                          ) : (
                            <span className="text-body text-muted-foreground">
                              {STATUS_LABEL[r.status]}
                            </span>
                          )}
                        </TableCell>
                      </TableRow>
                      {isOpen && (
                        <TableRow data-testid={`policies-import-row-${i}-diff`} className="hover:bg-transparent">
                          <TableCell colSpan={5} className="bg-surface-2/60 px-4 py-3">
                            <div className="grid gap-3 md:grid-cols-2">
                              <DiffPane
                                label={replaces ? `Before (${beforeLines} line${beforeLines === 1 ? "" : "s"})` : "Before"}
                                text={current?.policy ?? null}
                                emptyText="No policy yet"
                              />
                              <DiffPane
                                label={`After (${countLines(r.cedar)} line${countLines(r.cedar) === 1 ? "" : "s"})`}
                                text={r.cedar}
                                emptyText=""
                              />
                            </div>
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  )
                })}
              </TableBody>
            </Table>
          </SectionCard>
        )}

        <ConfirmActionDialog
          open={confirmOpen}
          onOpenChange={setConfirmOpen}
          title={
            uncheckedRows.length > 0
              ? `Replace up to ${possiblyReplaced} existing polic${possiblyReplaced === 1 ? "y" : "ies"}?`
              : replacedRows.length > 0
                ? `Replace ${replacedRows.length} existing polic${replacedRows.length === 1 ? "y" : "ies"}?`
                : `Apply ${validRows.length} polic${validRows.length === 1 ? "y" : "ies"}?`
          }
          consequence={consequence}
          confirmLabel={`Apply ${validRows.length} polic${validRows.length === 1 ? "y" : "ies"}`}
          tone={possiblyReplaced > 0 ? "danger" : "warning"}
          pending={busy}
          onConfirm={() => importMutation.mutateAsync()}
          testId="policies-import-confirm"
        />
      </div>
    </PermissionGate>
  )
}

function DiffPane({ label, text, emptyText }: { label: string; text: string | null; emptyText: string }) {
  return (
    <div className="min-w-0">
      <p className="text-meta font-medium text-fg-secondary mb-1">{label}</p>
      {text && text.trim() ? (
        <pre className="max-h-64 overflow-auto rounded border border-border bg-card px-3 py-2 font-mono text-meta text-foreground whitespace-pre-wrap break-words">
          {text.replace(/\s+$/, "")}
        </pre>
      ) : (
        <p className="rounded border border-dashed border-border px-3 py-2 text-meta text-fg-tertiary italic">
          {emptyText}
        </p>
      )}
    </div>
  )
}

export default function PoliciesImportPage() {
  // The "agent not onboarded → /onboard" guard is gone — every
  // project is created with its agent atomically.
  return <PoliciesImportPageInner />
}
