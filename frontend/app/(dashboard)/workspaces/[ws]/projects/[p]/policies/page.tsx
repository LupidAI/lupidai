"use client"
import { useState, useEffect, useRef, useCallback, useMemo } from "react"
import Link from "next/link"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Play, RefreshCw, Save, FileCode2,
  CheckCircle2, XCircle, AlertCircle,
  Search, Loader2, Download,
  BarChart3, ChevronDown,
  ChevronUp, Clock, ArrowUpDown, Upload, Terminal,
  ShieldCheck, BookOpen, Plus,
  ListChecks, Code2, ArrowRight,
} from "lucide-react"
import { cn } from "@/lib/utils"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs"
import { PageHeader, type PageHeaderOverflowAction } from "@/components/page-header"
import { StatusBadge } from "@/components/ui/status-badge"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { PermissionGate } from "@/components/permission-gate"
import { PolicyGuideDialog } from "@/components/policies/policy-guide-dialog"
import { EffectiveAccessCard } from "@/components/policies/effective-access-card"
import { AlsoEnforcedStrip } from "@/components/policies/also-enforced-strip"
import { PolicySimulator } from "@/components/policies/policy-simulator"
import { CedarCodeEditor } from "@/components/policies/cedar-code-editor"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import type { Agent } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"
import { useProjectBasePath } from "@/lib/project-path"
import { handleProposalOutcome, isProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { ShellCommandsTab } from "@/components/endpoint/shell/shell-commands-tab"
import { draftShellWarnings, policyFingerprint } from "@/lib/shell-commands"
import { useShellCatalog } from "@/components/endpoint/shell/catalog-browser"
import { isApiStatus } from "@/lib/errors"
import { intentClasses } from "@/lib/status"

// ─── Types ───────────────────────────────────────────────────────────────────

type SortKey = "name-asc" | "name-desc" | "size-asc" | "size-desc"
type FileTypeFilter = "all" | "agent" | "global"

// ─── Constants ───────────────────────────────────────────────────────────────

const UUID_CEDAR_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.cedar$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
// Basic Cedar syntax validation — checks for permit/forbid and balanced parens.
// Returns an error string, or null if valid.
function validateCedar(text: string): string | null {
  const trimmed = text.trim()
  if (!trimmed) return null
  if (!/(permit|forbid)\s*\(/.test(trimmed)) {
    return "Policy must contain at least one permit() or forbid() statement"
  }
  let depth = 0
  for (const ch of trimmed) {
    if (ch === "(") depth++
    if (ch === ")") depth--
    if (depth < 0) return "Mismatched closing parenthesis in policy"
  }
  if (depth !== 0) return "Unclosed parenthesis — check your policy brackets"
  return null
}

// Canonical `@advice(...)` grammar (mirror of the backend
// `validate_advice_annotations` / `parse_require_hitl` contract, CLAUDE.md B3 +
// G23): bare `require_hitl` OR `require_hitl:key=value[,key=value]` where keys
// are lowercase and values are integers. Tier-style strings like
// `require_hitl:tier1` are rejected.
const ADVICE_RE =
  /^@advice\("(require_hitl|require_hitl:[a-z]+=\d+(?:,[a-z]+=\d+)*)"\)$/

// Observe-only: scan the raw Cedar text for `@advice(...)` tokens whose payload
// doesn't conform to the grammar above. Returns the non-conforming raw tokens.
// The server's `validate_advice_annotations` remains authoritative — this only
// warns inline so non-Cedar operators catch a typo before submitting.
function findNonStandardAdvice(text: string): string[] {
  const tokens = text.match(/@advice\([^)]*\)/g) ?? []
  const bad: string[] = []
  for (const tok of tokens) {
    if (!ADVICE_RE.test(tok.trim())) bad.push(tok.trim())
  }
  return bad
}

// Show bytes for sub-1 KB files instead of "0.0 KB"
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  return `${(bytes / 1024).toFixed(1)} KB`
}

// Strip characters that are invalid in filenames on all OS
function sanitizeFilename(name: string): string {
  return name.replace(/[/\\:*?"<>|]/g, "_")
}

// Test-fixture detector — used by the analytics panel's "production"
// counter to deduct QA / auto-generated agents from the headline.
/**
 * Display name for an agent (issue #27: names, not IDs). Per-device agents are
 * registered as `device:<hostname>`; the prefix is an internal namespace, so
 * the operator sees the hostname. Other names pass through unchanged.
 */
function agentDisplayName(name: string): string {
  const stripped = name.startsWith("device:") ? name.slice("device:".length) : name
  return stripped.length > 0 ? stripped : name
}

function isTestFixture(name: string): boolean {
  return /^(qa|test|fixture)-/i.test(name) || /-\d{10,}$/.test(name)
}

// ─── View switch (W4-T1) ─────────────────────────────────────────────────────
// `?view=summary|cedar`; Summary is the default. Read from the URL the same
// way the `?agent=` deep link is, so tests and deep links agree.
type PolicyView = "summary" | "cedar"

function readViewParam(): PolicyView {
  if (typeof window === "undefined") return "summary"
  return new URLSearchParams(window.location.search).get("view") === "cedar" ? "cedar" : "summary"
}

// W6P-T6: comment lines AFTER the folded header (next to the rules they
// explain). They stay inline in the editor — hiding non-contiguous lines would
// break the real line numbers the gutter, diagnostics and "Line N" jumps use —
// so the fold says exactly how many comment lines it does NOT hide.
function inlineCommentLines(text: string, skip: number): number {
  let n = 0
  const lines = text.split("\n")
  for (let i = skip; i < lines.length; i++) {
    if (lines[i].trim().startsWith("//")) n++
  }
  return n
}

// Leading contiguous `//` comment block (the engineering notes the default
// policy ships with). Display-only fold: the saved text never changes.
// Returns the number of lines to hide (trailing blank lines included so the
// first visible line is code).
function leadingNoteLines(text: string): number {
  const lines = text.split("\n")
  let n = 0
  let lastComment = -1
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim()
    if (t.startsWith("//")) {
      lastComment = i
      n = i + 1
    } else if (t === "") {
      n = i + 1
    } else {
      break
    }
  }
  if (lastComment < 0) return 0
  return n
}

// Server-side validation messages sometimes carry a position ("at line 12",
// "line 12, column 3"). Surface the line up front; drop any API path.
function describeServerError(message: string): { line: number | null; text: string } {
  const m = /\bline\s+(\d+)/i.exec(message)
  const text = message.replace(/\/api\/v\d+\/\S+/g, "").replace(/\s{2,}/g, " ").trim()
  return { line: m ? Number(m[1]) : null, text }
}

// W4-T3 adds `items[]` with a per-item `severity` to `draftShellWarnings`.
// Read it defensively so either merge order works: without `items`, every
// legacy field renders as an error, as before.
type ShellWarningSeverityLocal = "notice" | "error"
interface ShellWarningItemLocal {
  kind: string
  severity: ShellWarningSeverityLocal
  actions: string[]
  message: string
}

function normalizeShellWarnings(w: ReturnType<typeof draftShellWarnings>, catalogError: boolean): ShellWarningItemLocal[] {
  const maybe = (w as Partial<{ items: ShellWarningItemLocal[] }>).items
  if (Array.isArray(maybe)) {
    return maybe
      .filter(i => i.kind !== "catalog_unavailable" || catalogError)
      .map(i => ({
        kind: i.kind,
        severity: i.severity === "notice" ? "notice" : "error",
        actions: Array.isArray(i.actions) ? i.actions : [],
        message: i.message,
      }))
  }
  const items: ShellWarningItemLocal[] = []
  if (w.wildcards.length > 0) {
    items.push({
      kind: "wildcard",
      severity: "error",
      actions: w.wildcards,
      message: "A permit allows every command of a shell tool, with no per-command review.",
    })
  }
  if (w.hardFloor.length > 0) {
    items.push({
      kind: "hard_floor",
      severity: "error",
      actions: w.hardFloor,
      message: "Permits never-allowed commands (can run programs, reach the network or escalate).",
    })
  }
  if (w.uncatalogued.length > 0) {
    items.push({
      kind: "uncatalogued",
      severity: "error",
      actions: w.uncatalogued,
      message: "Not in the command catalog (treated as High risk; flags are not checked).",
    })
  }
  if (w.catalogUnavailable && catalogError) {
    items.push({
      kind: "catalog_unavailable",
      severity: "error",
      actions: [],
      message: "Couldn't load the command catalog, so the shell commands in this policy could not be checked for risk.",
    })
  }
  return items
}

// ─── Page ────────────────────────────────────────────────────────────────────

function ToolbarButtonSkeleton() {
  return (
    <span
      aria-hidden
      data-testid="policies-toolbar-skeleton"
      className="inline-block h-8 w-28 animate-pulse border border-border bg-muted/40"
    />
  )
}

function PoliciesPageInner({ agentId }: { agentId: string }) {
  const qc = useQueryClient()
  const { project, effectiveAddons } = useProjectContext()
  const base = useProjectBasePath()
  // use isOperator (not just isAdmin) so operators get Cmd+S + auto-save
  const { isAdmin, isOperator } = useAuth()

  // Selected agent defaults to the project's agent. Endpoint projects also
  // own per-device agents (the shield-proxy Gate-2 principal is the device
  // agent), whose policy files show up in the Files tab; those rows — and a
  // `?agent=<uuid>` deep link — switch the editor to that agent. Only agents
  // with a policy file in THIS project's list are selectable (see
  // `selectAgent`), so this can't reach a sibling project's agent.
  const [requestedAgentId, setRequestedAgentId] = useState<string | null>(() => {
    if (typeof window === "undefined") return null
    const q = new URLSearchParams(window.location.search).get("agent")
    return q && UUID_RE.test(q) ? q : null
  })

  // ── Policy editor state ──
  const [policyText, setPolicyText] = useState("")
  const [isDirty, setIsDirty] = useState(false)
  // Z26-FE — when a save is queued for approval (backend returns 202 /
  // `queued_awaiting_approval`), pin a persistent banner with a link to the
  // Revisions tab instead of a transient success toast. The save is NOT live
  // until the revision is approved + applied. Cleared on the applied path and
  // whenever the operator resumes editing.
  const [queuedRevisionId, setQueuedRevisionId] = useState<string | null>(null)
  const queuedRef = useRef<string | null>(null)
  useEffect(() => { queuedRef.current = queuedRevisionId }, [queuedRevisionId])
  // Last server-side save error (validation etc.), shown inline.
  const [saveError, setSaveError] = useState<string | null>(null)
  // H3: the live text the editor content was loaded from (`undefined` = not
  // loaded yet). Its fingerprint is sent as `expected_base_sha256`.
  const baseTextRef = useRef<string | null | undefined>(undefined)
  // H3: a save refused because the live policy moved (409 stale_base at
  // propose, or `stale_revision: …` at apply). Holds the operator's edit so a
  // reload never loses it.
  const [saveConflict, setSaveConflict] = useState<{ myEdit: string; reloaded: boolean } | null>(null)
  // I-6: a Shell-commands change landed while the editor held text that is
  // not the live policy (a pending revision's text). Never overwrite silently —
  // offer an explicit "Load live policy".
  const [editorStale, setEditorStale] = useState(false)
  const isEndpointProject = project.kind === "endpoint"
  // W4-T1: Summary (plain-language) vs Cedar (editor) view, `?view=`.
  const [view, setViewState] = useState<PolicyView>(readViewParam)
  const setView = useCallback((next: PolicyView) => {
    setViewState(next)
    if (typeof window === "undefined") return
    const url = new URL(window.location.href)
    if (next === "summary") url.searchParams.delete("view")
    else url.searchParams.set("view", next)
    window.history.replaceState(null, "", url.toString())
  }, [])
  // Leading `//` notes block folded by default (display only).
  const [notesOpen, setNotesOpen] = useState(false)
  // FR-T7: the folded line count is frozen while the operator edits. It is
  // re-derived only when text is loaded from outside the editor or the fold
  // is toggled — never from live keystrokes, or a typed blank/`//` line at
  // the top of the visible text would vanish into the fold.
  const [foldCount, setFoldCount] = useState(0)
  // Every load/replace of the editor text from outside the editor goes
  // through here so the fold boundary is recomputed for the new text.
  const loadEditorText = useCallback((text: string) => {
    setPolicyText(text)
    setFoldCount(leadingNoteLines(text))
  }, [])
  // Line (1-based, in the full text) to reveal once the Cedar view mounts.
  const [pendingLine, setPendingLine] = useState<number | null>(null)
  const editorRef = useRef<HTMLTextAreaElement | null>(null)
  const [guideOpen, setGuideOpen] = useState(false)
  const importLinkRef = useRef<HTMLAnchorElement | null>(null)
  // Right-hand panel tab, controlled so "Restrict to approved commands" can
  // land on the Shell commands tab.
  const [rightTab, setRightTab] = useState<string>(isEndpointProject ? "shell" : "simulator")
  // W4-T1 (review): "Restrict to approved commands →" must do something
  // visible even when Shell is already the active tab and the right panel is
  // stacked below the summary (< xl) — scroll it into view and move focus.
  const rightPanelRef = useRef<HTMLDivElement | null>(null)
  const focusShellTab = useCallback(() => {
    setRightTab("shell")
    requestAnimationFrame(() => {
      const el = rightPanelRef.current
      if (!el) return
      if (typeof el.scrollIntoView === "function") el.scrollIntoView({ block: "start", behavior: "smooth" })
      el.focus({ preventScroll: true })
    })
  }, [])
  // isDirtyRef mirrors isDirty to avoid stale closures in concurrent rendering
  const isDirtyRef = useRef(isDirty)

  // ── Policy files state ──
  const [fileSearch, setFileSearch] = useState("")
  const [sortBy, setSortBy] = useState<SortKey>("name-asc")
  const [fileTypeFilter, setFileTypeFilter] = useState<FileTypeFilter>("all")

  // ── Queries ──
  // The rail needs ALL agents (search runs over the full set; partial
  // results would surprise operators).  API caps each page at ~200, so
  // we walk pages until exhausted rather than relying on a single bumped
  // limit (which silently truncates as deployments grow).
  // SAFETY guard at 100k stops a buggy server returning full pages
  // forever; well above realistic deployment sizes.
  const { data: agentsData } = useQuery({
    queryKey: ["agents", "all"],
    queryFn: async () => {
      const PAGE_SIZE = 200
      const SAFETY = 100_000
      let offset = 0
      const acc: Agent[] = []
      // eslint-disable-next-line no-constant-condition
      while (true) {
        const resp = await api.workspaces.agents.list(project.workspace_id, { limit: PAGE_SIZE, offset })
        const batch = resp.agents ?? []
        if (batch.length === 0) break
        acc.push(...batch)
        if (batch.length < PAGE_SIZE) break
        offset += PAGE_SIZE
        // Safety guard at SAFETY (100k) agents — break the pagination
        // loop without surfacing dev-console noise.  Operators with
        // legitimate >100k agents need the rail to be virtualized,
        // which is a separate work item.
        if (offset >= SAFETY) break
      }
      return { agents: acc, total: acc.length, offset: 0, limit: acc.length }
    },
  })

  const { data: policiesListData, isLoading: policiesListLoading } = useQuery({
    queryKey: ["project", project.project_id, "policies-list"],
    queryFn: () => api.policies.list(project.workspace_id, project.project_id),
    refetchInterval: 30_000,
  })

  // Agents that own a policy file in THIS project (sorted, deterministic).
  const policyAgentIds = useMemo(
    () =>
      (policiesListData?.policies ?? [])
        .filter(p => UUID_CEDAR_RE.test(p.name))
        .map(p => p.name.replace(/\.cedar$/, ""))
        .sort(),
    [policiesListData],
  )
  // Task J (J-5): on an ENDPOINT project the engine enforces the per-device
  // agent's policy (the shield-proxy Gate-2 principal), so that is the
  // default; the project agent stays one click away in the selector. A
  // project with no device-agent policy yet falls back to the project agent.
  const deviceAgentId = isEndpointProject
    ? (policyAgentIds.find(id => id !== agentId) ?? null)
    : null
  const defaultAgentId = deviceAgentId ?? agentId
  // The requested agent is honoured when it is the project agent or this
  // project's policy list confirms it owns a policy file here; otherwise the
  // default. On an endpoint project nothing is opened until the list has
  // loaded, so the project agent never flashes in before the device agent.
  const selectedAgentId =
    requestedAgentId &&
    (requestedAgentId === agentId || policyAgentIds.includes(requestedAgentId))
      ? requestedAgentId
      : isEndpointProject && policiesListLoading
        ? ""
        : defaultAgentId

  // Z40 — pending-proposals query removed. The proposals namespace was
  // superseded by the Revisions API (backend now returns 410 Gone). The
  // policies page no longer surfaces a proposal-inbox badge here.

  const {
    data: policyData,
    isLoading: policyLoading,
    isError: policyError,
    refetch: refetchPolicy,
  } = useQuery({
    queryKey: ["project", project.project_id, "policy", selectedAgentId],
    queryFn: () => api.policies.getForAgent(selectedAgentId),
    enabled: !!selectedAgentId,
  })

  useEffect(() => { isDirtyRef.current = isDirty }, [isDirty])

  // m-1: the pending-approval banner follows the revision. Once it leaves the
  // in-flight states (applied, rejected, superseded, …) drop the banner and
  // re-read the live policy.
  const queuedRevQ = useQuery({
    queryKey: ["revisions", "policy-queued", queuedRevisionId],
    queryFn: () => api.revisions.get(project.workspace_id, project.project_id, queuedRevisionId ?? ""),
    enabled: !!queuedRevisionId,
    refetchInterval: 15_000,
    retry: false,
  })
  const queuedRevState = queuedRevQ.data?.state
  useEffect(() => {
    if (!queuedRevisionId || !queuedRevState) return
    const inFlight = ["draft", "validating", "simulating", "awaiting_approval", "approved"]
    if (inFlight.includes(queuedRevState)) return
    queuedRef.current = null
    // eslint-disable-next-line react-hooks/set-state-in-effect -- reacting to a polled server state change
    setQueuedRevisionId(null)
    void refetchPolicy()
  }, [queuedRevisionId, queuedRevState, refetchPolicy])

  useEffect(() => {
    // Keep the submitted text in the editor while its revision is pending.
    if (policyData && !isDirtyRef.current && !queuedRef.current) {
      loadEditorText(policyData.policy ?? "")
      // H3: remember the live text this edit is based on (CAS base).
      baseTextRef.current = policyData.policy ?? null
    }
  }, [policyData, loadEditorText])

  // ── Unsaved-changes leave warning (page navigation) ──
  useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (isDirtyRef.current) {
        e.preventDefault()
        e.returnValue = ""
      }
    }
    window.addEventListener("beforeunload", onBeforeUnload)
    return () => window.removeEventListener("beforeunload", onBeforeUnload)
  }, [])

  // ── Mutations ──
  const reload = useMutation({
    mutationFn: () => api.tenant.policies.reload(),
    onSuccess: () => {
      toast.success("Policies reloaded from disk")
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "policies-list"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  // Z26-FE — `PUT /policies/:agent_id` now routes through the Revisions
  // orchestrator and returns a `ProposalOutcome` envelope. Re-dispatch the
  // toast (with View-revision link) via the shared helper and gate cache
  // invalidation on the applied-live path so a queued change doesn't
  // wipe the editor's view of the still-current policy text.
  const savePolicy = useMutation({
    mutationFn: async () => {
      const base = baseTextRef.current === undefined ? undefined : await policyFingerprint(baseTextRef.current)
      return api.policies.updateForProject(project.workspace_id, project.project_id, selectedAgentId, policyText, base)
    },
    onSuccess: (raw) => {
      const outcome = isProposalOutcome(raw) ? raw : null
      if (outcome?.outcome === "queued_awaiting_approval") {
        // Queued path: NOT enforced yet. Pin the persistent banner (with a
        // Revisions-tab link) instead of a transient success toast. The text
        // WAS saved (as a revision), so the editor is no longer "unsaved" —
        // the badge reads "Pending approval" until it is applied or edited.
        setQueuedRevisionId(outcome.revision_id)
        setIsDirty(false)
        isDirtyRef.current = false
        setSaveError(null)
        return
      }
      // Applied-live (or legacy shape): clear any prior queued banner and
      // re-dispatch the success toast via the shared helper.
      setQueuedRevisionId(null)
      setSaveError(null)
      // Clear dirty for every applied shape (incl. legacy envelopes without
      // `outcome`), so "Unsaved changes" never lingers after a good save.
      setIsDirty(false)
      isDirtyRef.current = false
      handleProposalOutcome(raw, {
        wsId: project.workspace_id,
        pId: project.project_id,
        verbApplied: "Policy saved",
        verbQueued: "Policy submitted for approval",
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["project", project.project_id, "policy", selectedAgentId] })
          qc.invalidateQueries({ queryKey: ["project", project.project_id, "policies-list"] })
        },
      })
    },
    // Server validation errors render inline under the editor (role=alert),
    // not as a transient toast, so the operator can read them while fixing.
    onError: (e: Error) => {
      if (isApiStatus(e, 409)) {
        setSaveConflict({ myEdit: policyText, reloaded: false })
        return
      }
      setSaveError(e.message)
    },
  })

  // I-6: after a Shell-commands change, re-read the live policy. If the editor
  // shows anything other than live text (pending revision text), mark it stale
  // instead of overwriting.
  const handleStructuredSubmit = useCallback(() => {
    if (isDirtyRef.current || queuedRef.current) setEditorStale(true)
    void refetchPolicy()
  }, [refetchPolicy])

  const loadLivePolicy = useCallback(() => {
    setEditorStale(false)
    setQueuedRevisionId(null)
    queuedRef.current = null
    setIsDirty(false)
    isDirtyRef.current = false
    loadEditorText(policyData?.policy ?? "")
    baseTextRef.current = policyData?.policy ?? null
    void refetchPolicy()
  }, [policyData, refetchPolicy, loadEditorText])

  // Manual save BLOCKS on Cedar errors
  const handleSave = useCallback(() => {
    if (!selectedAgentId) {
      toast.error("No agent attached to this project")
      return
    }
    if (!isDirtyRef.current || savePolicy.isPending) return
    const error = validateCedar(policyText)
    if (error) {
      toast.error(`Policy error: ${error}`, { duration: 5000 })
      return  // ← block, don't save invalid Cedar
    }
    savePolicy.mutate()
  }, [selectedAgentId, policyText, savePolicy])

  // Cmd+S uses isOperator so operators are not silently excluded
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "s") {
        e.preventDefault()
        if (isOperator) handleSave()
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [handleSave, isOperator])

  // Auto-save was removed on purpose: every save of an enforcement policy is
  // a revision, so saves happen only on an explicit Save (button or ⌘S).

  // Switch the editor to another agent of this project (policy file rows).
  const selectAgent = useCallback((id: string) => {
    if (id === selectedAgentId) return
    if (isDirtyRef.current) {
      toast.error("Save or discard your unsaved changes before switching agents")
      return
    }
    setQueuedRevisionId(null)
    setSaveError(null)
    setRequestedAgentId(id === defaultAgentId ? null : id)
    loadEditorText("")
    const url = new URL(window.location.href)
    if (id === defaultAgentId) url.searchParams.delete("agent")
    else url.searchParams.set("agent", id)
    window.history.replaceState(null, "", url.toString())
  }, [selectedAgentId, defaultAgentId, loadEditorText])

  // ── Derived ──
  const agents = agentsData?.agents ?? []
  const allPolicies = policiesListData?.policies ?? []
  const selectedAgent = agents.find(a => a.agent_id === selectedAgentId)
  // Display name for an agent id, falling back to a short id when the agent
  // isn't in the inventory (yet).
  const agentLabel = (id: string, fallback: string = `agent ${id.slice(0, 8)}`) => {
    const name = agents.find(a => a.agent_id === id)?.name
    return name ? agentDisplayName(name) : fallback
  }
  // Task J (J-5): selector options — device agents first, then the project agent.
  const agentSelectIds = [
    ...policyAgentIds.filter(id => id !== agentId),
    ...(agentId ? [agentId] : []),
  ]
  const lineCount = policyText.split("\n").length
  const charCount = policyText.length
  // m-10: advisory, non-blocking — the server catalog stays authoritative.
  const catalogQ = useShellCatalog()
  const shellWarnings = useMemo(
    () => draftShellWarnings(policyText, catalogQ.data),
    [policyText, catalogQ.data],
  )

  // H3 diff-safe reload after a stale save: load the live text into the
  // editor, keep the operator's edit alongside to re-apply by hand.
  const reloadAfterConflict = useCallback(async () => {
    const r = await refetchPolicy()
    const text = r.data?.policy ?? null
    baseTextRef.current = text
    setQueuedRevisionId(null)
    queuedRef.current = null
    setIsDirty(false)
    isDirtyRef.current = false
    loadEditorText(text ?? "")
    setSaveConflict(prev => (prev ? { ...prev, reloaded: true } : prev))
  }, [refetchPolicy, loadEditorText])
  const nonStandardAdvice = useMemo(
    () => findNonStandardAdvice(policyText),
    [policyText],
  )

  // W4-T1: warnings rendered by severity (`notice` → amber, `error` → red).
  const shellItems = useMemo(
    () => normalizeShellWarnings(shellWarnings, catalogQ.isError),
    [shellWarnings, catalogQ.isError],
  )
  const shellNotices = shellItems.filter(i => i.severity === "notice")
  const shellErrors = shellItems.filter(i => i.severity === "error")

  // W4-T1: fold the leading `//` notes block (display only).
  // FR-T7: while folded, the boundary is the frozen `foldCount` (onChange
  // always re-prepends the same hidden prefix, so those lines cannot change
  // under the fold and what the operator types stays visible). While open,
  // nothing is hidden, so the count tracks the live text for the labels.
  const liveNoteLines = useMemo(() => leadingNoteLines(policyText), [policyText])
  const noteLines = notesOpen ? liveNoteLines : foldCount
  const foldNotes = noteLines > 0 && !notesOpen
  const bodyCommentLines = useMemo(() => inlineCommentLines(policyText, noteLines), [policyText, noteLines])
  const hiddenPrefix = useMemo(
    () => (foldNotes ? policyText.split("\n").slice(0, noteLines).join("\n") + "\n" : ""),
    [foldNotes, policyText, noteLines],
  )
  const visibleText = foldNotes ? policyText.slice(hiddenPrefix.length) : policyText
  // W6-T6: the rejected save's line (full-text numbering) marks the editor
  // gutter; a line inside the folded notes has no visible row to mark.
  const editorDiagnostics = useMemo(() => {
    if (!saveError) return undefined
    const { line, text } = describeServerError(saveError)
    if (line == null || (foldNotes && line <= noteLines)) return undefined
    return [{ line, message: text }]
  }, [saveError, foldNotes, noteLines])

  // "View in Cedar" from the summary: switch views, unfold the notes when
  // the target line is inside them, then place the caret on that line.
  const viewInCedar = useCallback((line?: number) => {
    if (line != null && line <= noteLines) setNotesOpen(true)
    setPendingLine(line ?? null)
    setView("cedar")
  }, [noteLines, setView])
  useEffect(() => {
    if (view !== "cedar" || pendingLine == null) return
    const ta = editorRef.current
    if (!ta) return
    const offsetLines = foldNotes ? noteLines : 0
    const target = Math.max(0, pendingLine - 1 - offsetLines)
    const lines = ta.value.split("\n")
    let pos = 0
    for (let i = 0; i < target && i < lines.length; i++) pos += lines[i].length + 1
    ta.focus()
    ta.setSelectionRange(pos, pos)
    const lineHeight = 18
    ta.scrollTop = Math.max(0, target * lineHeight - lineHeight * 3)
    setPendingLine(null)
  }, [view, pendingLine, foldNotes, noteLines])

  // Agents that are "placeholders" on an endpoint project: the project agent
  // is not what the device enforces once a device agent exists.
  const placeholderAgentId = deviceAgentId ? agentId : null
  const isPlaceholderSelected = !!placeholderAgentId && selectedAgentId === placeholderAgentId
  const enforcementLabel = (id: string) =>
    id === placeholderAgentId ? "Not enforced (placeholder)" : "Enforced on device"

  const filteredPolicies = allPolicies
    .filter(p => fileSearch === "" || p.name.toLowerCase().includes(fileSearch.toLowerCase()))
    .filter(p => {
      if (fileTypeFilter === "agent") return UUID_CEDAR_RE.test(p.name)
      if (fileTypeFilter === "global") return !UUID_CEDAR_RE.test(p.name)
      return true
    })
    .sort((a, b) => {
      if (sortBy === "name-asc") return a.name.localeCompare(b.name)
      if (sortBy === "name-desc") return b.name.localeCompare(a.name)
      if (sortBy === "size-asc") return a.size_bytes - b.size_bytes
      if (sortBy === "size-desc") return b.size_bytes - a.size_bytes
      return 0
    })

  // Tab badge shows filtered count when filter is active
  const isFiltered = fileSearch !== "" || fileTypeFilter !== "all"
  const policyBadgeCount = isFiltered ? filteredPolicies.length : (policiesListData?.total ?? 0)

  // Analytics derived data
  const agentPolicies = allPolicies.filter(p => UUID_CEDAR_RE.test(p.name))
  const globalPolicies = allPolicies.filter(p => !UUID_CEDAR_RE.test(p.name))
  // Agent ids that own a policy file in this project, other than the one
  // being edited — offered from the "no policy file" banner.
  const projectPolicyAgentIds = agentPolicies.map(p => p.name.replace(/\.cedar$/, ""))
  const otherAgentPolicyIds = projectPolicyAgentIds.filter(id => id !== selectedAgentId)
  const agentsWithPolicySet = new Set(agentPolicies.map(p => p.name.replace(/\.cedar$/, "")))
  // count only agents that are BOTH registered AND have a policy file (not orphaned files)
  const agentsActuallyCovered = agents.filter(a => agentsWithPolicySet.has(a.agent_id))
  // W4-T1 (UX-23): a placeholder agent (the project agent on an endpoint
  // project that already has a device agent) is not enforced anywhere, so it
  // is not "without policy" — it is listed separately, labelled as such.
  const placeholderIdForCoverage = isEndpointProject && policyAgentIds.some(id => id !== agentId) ? agentId : null
  const agentsWithoutPolicy = agents.filter(
    a => !agentsWithPolicySet.has(a.agent_id) && a.agent_id !== placeholderIdForCoverage,
  )
  const placeholderAgents = agents.filter(
    a => a.agent_id === placeholderIdForCoverage && !agentsWithPolicySet.has(a.agent_id),
  )
  // W5-T10 (UX-23): the placeholder is excluded from the "without policy"
  // list, so it must be excluded from the denominator too — otherwise the
  // headline reads "1 / 2 · 50%" while the banner says "All agents have a
  // policy file".  Ratio, bar and banner all derive from `countedAgents`;
  // the placeholder is surfaced separately as "not counted".
  const placeholderIds = new Set(placeholderAgents.map(a => a.agent_id))
  const countedAgents = agents.filter(a => !placeholderIds.has(a.agent_id))
  const top5Largest = [...allPolicies].sort((a, b) => b.size_bytes - a.size_bytes).slice(0, 5)
  const coveragePct = countedAgents.length > 0
    ? Math.round((agentsActuallyCovered.length / countedAgents.length) * 100)
    : 0

  // The policy editor is scoped to the project's single agent. There is no
  // cross-agent switch within this page, so the files list and the
  // "agents without policy" analytics rows are rendered as non-interactive
  // panels (see the JSX below) rather than no-op buttons.

  // Sanitize filename to avoid OS-illegal characters
  function exportPolicy() {
    if (!policyText || !selectedAgentId) return
    const rawName = selectedAgent?.name ?? selectedAgentId
    const filename = `${sanitizeFilename(rawName)}.cedar`
    const blob = new Blob([policyText], { type: "text/plain" })
    const url = URL.createObjectURL(blob)
    const a = document.createElement("a")
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
    toast.success(`Exported ${filename}`)
  }


  // ─────────────────────────────────────────────────────────────────────────

  // W5P-T7: the default-posture notice ("All shell commands are allowed")
  // is the most consequential thing on the page, so it renders at the TOP of
  // the editor card in both views (it used to sit under the editor, below
  // the fold at 1440x900). It is not save feedback: it describes the live
  // posture, so it lives outside `renderSaveFeedback`.
  const renderShellNotices = (flat: boolean) => {
    if (shellNotices.length === 0) return null
    const box = flat ? "px-3 py-2 border-b" : "rounded-md border px-3 py-2"
    return (
      <>
      {shellNotices.map(item => (
        /* W4-T1: `notice` severity — the product's own default
           posture, amber + a way forward, never red. */
        <div
          key={item.kind}
          role="status"
          data-testid="policy-shell-notice"
          className={cn("flex flex-wrap items-center gap-x-3 gap-y-1.5 text-body", box, intentClasses("warn"))}
        >
          <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden />
          <span className="flex-1 min-w-[12rem]">{item.message}</span>
          {isEndpointProject && (
            <Button
              variant="outline"
              size="sm"
              className="h-7"
              onClick={focusShellTab}
              data-testid="policy-shell-notice-cta"
            >
              Restrict to approved commands <ArrowRight className="ml-1 size-3.5" aria-hidden />
            </Button>
          )}
        </div>
      ))}
      </>
    )
  }

  // W4-T1 (review): every piece of save feedback — stale editor, 409
  // conflict, shell-risk errors, server rejection, non-standard advice — is
  // reachable from BOTH views, because Save (header primary + ⌘S) works from
  // the Summary too. `flat` stacks the rows under the editor with a top
  // border; the Summary gets rounded boxes.
  const renderSaveFeedback = (flat: boolean) => {
    const box = flat ? "px-3 py-2 border-t" : "rounded-md border px-3 py-2"
    return (
      <>
      {editorStale && (
        <div
          role="status"
          data-testid="policy-editor-stale"
          className={cn("flex flex-wrap items-center gap-2 text-body", box)}
          style={{ borderColor: "var(--audit-outcome-flag)" }}
        >
          <AlertCircle className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
          <span>The live policy changed from Shell commands — this editor text is out of date.</span>
          <Button size="sm" variant="outline" className="h-6 text-xs" onClick={loadLivePolicy} data-testid="policy-editor-load-live">
            Load live policy (discards editor text)
          </Button>
        </div>
      )}
      {saveConflict && (
        <div
          role="alert"
          data-testid="policy-save-conflict"
          className={cn("space-y-2 text-body", box)}
          style={{ borderColor: "var(--audit-outcome-flag)" }}
        >
          <p className="flex items-center gap-1.5">
            <AlertCircle className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
            <span className="font-medium">The live policy changed — reload and re-apply your edit.</span>
            <span className="text-muted-foreground">Nothing was saved.</span>
          </p>
          <div className="flex flex-wrap gap-2">
            {!saveConflict.reloaded && (
              <Button size="sm" variant="outline" className="h-6 text-xs" onClick={() => void reloadAfterConflict()} data-testid="policy-conflict-reload">
                Reload live policy (your edit is kept below)
              </Button>
            )}
            <Button size="sm" variant="ghost" className="h-6 text-xs" onClick={() => setSaveConflict(null)} data-testid="policy-conflict-dismiss">
              Dismiss
            </Button>
          </div>
          {saveConflict.reloaded && (
            <label className="block space-y-1 text-meta text-muted-foreground">
              Your edit (re-apply the parts you still want, then save):
              <Textarea
                readOnly
                name="policy-conflict-your-edit"
                spellCheck={false}
                value={saveConflict.myEdit}
                data-testid="policy-conflict-your-edit"
                className="font-mono text-xs min-h-[120px]"
              />
            </label>
          )}
        </div>
      )}
      {shellErrors.length > 0 && (
        <div
          data-testid="policy-shell-warning"
          className={cn("flex items-start gap-1.5 text-body", box)}
          style={{ borderColor: "var(--audit-risk-high)" }}
        >
          <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" style={{ color: "var(--audit-risk-high)" }} />
          <span>
            {shellErrors.map(item => (
              <span
                key={item.kind}
                className="block"
                data-testid={item.kind === "catalog_unavailable" ? "policy-shell-warning-catalog-unavailable" : undefined}
              >
                {item.message}
                {item.actions.length > 0 && (
                  <>
                    {" "}
                    <span className="font-mono">{item.actions.join(", ")}</span>
                  </>
                )}
              </span>
            ))}
          </span>
        </div>
      )}
      {saveError && (() => {
        const { line, text } = describeServerError(saveError)
        return (
          <div
            role="alert"
            data-testid="policy-save-error"
            className={cn("flex items-start gap-1.5 text-body", box)}
            style={{
              borderColor: "var(--audit-outcome-deny)",
              color: "var(--audit-outcome-deny)",
            }}
          >
            <XCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
            <span>
              <span className="font-medium">
                Not saved — the server rejected this policy{line != null ? ` (line ${line})` : ""}.
              </span>{" "}
              <span className="font-mono break-all">{text}</span>
            </span>
          </div>
        )
      })()}
      {nonStandardAdvice.length > 0 && (
        <div
          className={cn("flex items-start gap-1.5 border-amber-400/20 bg-amber-400/10 text-amber-400", box)}
          data-testid="advice-warning"
        >
          <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
          <span className="text-body">
            Non-standard advice payload — only{" "}
            <code className="font-mono">require_hitl</code> and{" "}
            <code className="font-mono">require_hitl:approvals=N,timeout=S</code>{" "}
            are valid. Other forms are silently ignored.
            {nonStandardAdvice.length > 0 && (
              <span className="block mt-0.5 font-mono opacity-80 break-all">
                {nonStandardAdvice.join("  ·  ")}
              </span>
            )}
          </span>
        </div>
      )}
      </>
    )
  }

  return (
    <TooltipProvider>
      <div className="flex flex-col gap-5">
        {/* W4-T1: one page header. View switch as the secondary action,
            ONE context-aware primary (save when dirty, otherwise New rule),
            everything else in the ⋯ overflow. W6P-T6: no separate "Guided
            builder" button here — the builder is the "Guided builder" sub-tab
            above, and "New rule" is its one call to action on this page. */}
        <PageHeader
          icon={ShieldCheck}
          title="Policies"
          status={
            selectedAgentId ? (
              <StatusBadge
                intent={isDirty ? "warn" : queuedRevisionId ? "pending" : "ok"}
                label={isDirty ? "Unsaved changes" : queuedRevisionId ? "Pending approval" : "Saved"}
                testId="policy-save-state"
              />
            ) : undefined
          }
          description={
            // P-2: endpoint projects are enforced on the device, not
            // "in-process by the SDK" (there is no SDK here) or "at the
            // gateway". W6P-T6: product language only — no internal
            // component names in copy (plan §4).
            isEndpointProject
              ? "Author and simulate fine-grained authorization. Saved policies are enforced on the device."
              : "Author and simulate fine-grained authorization. Saved policies are enforced by the Lupid SDK and at the gateway."
          }
          secondaryActions={
            <div className="flex items-center gap-2 flex-wrap" data-testid="policies-toolbar">
              <div
                role="group"
                aria-label="View"
                data-testid="policies-view-switch"
                className="inline-flex h-8 items-center rounded-lg border border-border p-0.5"
              >
                {(["summary", "cedar"] as const).map(v => (
                  <button
                    key={v}
                    type="button"
                    aria-pressed={view === v}
                    data-testid={`policies-view-${v}`}
                    onClick={() => setView(v)}
                    className={cn(
                      "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-body font-medium transition-colors",
                      view === v ? "bg-surface-2 text-foreground" : "text-fg-secondary hover:text-foreground",
                    )}
                  >
                    {v === "summary" ? <ListChecks className="size-3.5" aria-hidden /> : <Code2 className="size-3.5" aria-hidden />}
                    {v === "summary" ? "Summary" : "Cedar"}
                  </button>
                ))}
              </div>
            </div>
          }
          primaryAction={
            selectedAgentId && isDirty ? (
              <PermissionGate
                minRole="operator"
                fallback={<span className="text-body text-fg-secondary">Requires elevated permissions</span>}
              >
                <Tooltip>
                  <TooltipTrigger render={
                    <Button
                      size="sm"
                      onClick={handleSave}
                      disabled={savePolicy.isPending}
                      data-testid="policy-save-button"
                    >
                      {savePolicy.isPending
                        ? <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" />
                        : <Save className="h-3.5 w-3.5 mr-1.5" />}
                      {savePolicy.isPending ? "Saving…" : "Save & submit for review"}
                    </Button>
                  } />
                  <TooltipContent side="bottom">Save policy (⌘S). Applies now or waits for approval, depending on tenant governance.</TooltipContent>
                </Tooltip>
              </PermissionGate>
            ) : (
              <PermissionGate minRole="admin" loadingFallback={<ToolbarButtonSkeleton />}>
                <Link href={`${base}/policies/builder`} data-testid="policies-new-rule-link">
                  <Button size="sm">
                    <Plus className="h-3.5 w-3.5 mr-1.5" /> New rule
                  </Button>
                </Link>
              </PermissionGate>
            )
          }
          overflowActions={[
            ...(isAdmin
              ? ([
                  {
                    label: "Bulk import",
                    icon: Upload,
                    // Client-side navigation from a menu item: click the
                    // hidden Link below (no full reload, no router hook).
                    onSelect: () => importLinkRef.current?.click(),
                    testId: "policies-overflow-import",
                  },
                  {
                    label: reload.isPending ? "Reloading…" : "Force reload policies",
                    icon: RefreshCw,
                    disabled: reload.isPending,
                    onSelect: () => reload.mutate(),
                    testId: "policies-overflow-reload",
                  },
                ] satisfies PageHeaderOverflowAction[])
              : []),
            {
              label: "Policy guide",
              icon: BookOpen,
              onSelect: () => setGuideOpen(true),
              testId: "policies-overflow-guide",
            },
          ]}
          testId="policies-page-header"
        />
        {/* R95-10 — built-in, offline guide (the old GitHub link was the
            wrong repo and unreachable on air-gapped installs). */}
        <PolicyGuideDialog open={guideOpen} onOpenChange={setGuideOpen} />
        <Link ref={importLinkRef} href={`${base}/policies/import`} className="sr-only" tabIndex={-1} aria-hidden>
          Bulk import
        </Link>

        {/* The agent never changes within the page, so there's no "switch"
            to guard against. Unsaved changes are still flagged via
            beforeunload (window-level). */}

        {/* Two-pane working area (agent is fixed by the project context).
            Editor (8/12) — policy code editor + status.
            Right (4/12) — simulator/files/analytics tabs.
            On <lg viewports the columns stack: editor → tabs. */}
        {/* P-6: endpoint projects widen the split to the `xl` breakpoint —
            at 1024px the Shell commands panel (4/12 of ~1024px) was too
            cramped (tabs truncated, catalog results below the fold). Below
            `xl` it now stacks full-width instead. */}
        {/* W4P-T1: `items-start` sizes each column to its own content. The
            grid's default `stretch` pulled the short Summary card down to the
            height of the tall Shell-commands panel, leaving ~700px of empty
            bordered card under the "Also enforced" strip. The Cedar editor
            keeps its own `min-h` on the textarea, so it no longer needs the
            grid-level min height. */}
        <div
          className={cn(
            "grid grid-cols-1 gap-4 items-start",
            isEndpointProject ? "xl:grid-cols-12" : "lg:grid-cols-12",
          )}
        >

          {/* ── CENTER: Policy Editor ─────────────────────────────────── */}
          <Card
            data-testid="policy-editor-card"
            className={cn(
              "flex flex-col",
              isEndpointProject ? "xl:col-span-8" : "lg:col-span-8",
              // W4P-T1: the grid is `items-start` so the short Summary card
              // sizes to its content; the Cedar view opts back into
              // stretching so the textarea (flex-1) fills the row next to the
              // tall right panel instead of sitting at its 320px floor.
              view === "cedar" && (isEndpointProject ? "xl:self-stretch xl:min-h-[600px]" : "lg:self-stretch lg:min-h-[600px]"),
            )}
          >

            {/* Toolbar — agent is fixed by the project context, so the
                toolbar carries only post-selection actions: dirty state,
                export, auto-save toggle, save button. */}
            <CardHeader className="pb-3 border-b border-border">
              <div className="flex items-center gap-3 flex-wrap min-h-[2rem]">
                {/* Active agent label.  Mono UUID echo helps operators
                    cross-reference the rail without scrolling back. */}
                {/* Task J (J-5): endpoint projects can switch between the
                    device agent(s) and the project agent. */}
                {isEndpointProject && agentSelectIds.length > 1 && selectedAgentId ? (
                  /* W4-T1: two-line items — name, then whether the device
                     enforces that agent's policy. `items` gives the trigger
                     the plain name; the badge lives in the list only. */
                  <Select
                    value={selectedAgentId}
                    onValueChange={(v) => { if (typeof v === "string") selectAgent(v) }}
                    items={agentSelectIds.map(id => ({
                      value: id,
                      label: agentLabel(id),
                    }))}
                  >
                    <SelectTrigger
                      data-testid="policy-agent-select"
                      aria-label="Agent whose policy to edit"
                      className="max-w-[24rem]"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent align="start" alignItemWithTrigger={false} className="min-w-[20rem]">
                      {agentSelectIds.map(id => (
                        <SelectItem key={id} value={id} data-testid={`policy-agent-option-${id}`} className="py-1.5">
                          <span className="flex min-w-0 flex-col items-start gap-0.5 whitespace-normal">
                            <span className="text-body text-foreground">
                              {agentLabel(id)}
                            </span>
                            <StatusBadge
                              intent={id === placeholderAgentId ? "neutral" : "ok"}
                              label={enforcementLabel(id)}
                              size="sm"
                            />
                          </span>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : selectedAgentId ? (
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-sm font-medium text-foreground truncate">
                      {selectedAgent ? agentDisplayName(selectedAgent.name) : "(unknown)"}
                    </span>
                    <span className="text-meta font-mono text-muted-foreground shrink-0">
                      {selectedAgentId.slice(0, 8)}
                    </span>
                  </div>
                ) : (
                  <span className="text-sm text-muted-foreground">
                    Pick an agent from the rail to begin.
                  </span>
                )}
                {isEndpointProject && selectedAgentId && agentSelectIds.length > 1 && (
                  <StatusBadge
                    intent={isPlaceholderSelected ? "neutral" : "ok"}
                    label={enforcementLabel(selectedAgentId)}
                    testId="policy-agent-enforcement"
                  />
                )}

                <div className="flex items-center gap-2 ml-auto flex-wrap">
                  {/* Export button — always visible when a policy is loaded */}
                  {selectedAgentId && policyText && (
                    <Tooltip>
                      <TooltipTrigger render={
                        <Button
                          variant="ghost"
                          size="sm"
                          className="rounded-none h-7 w-7 p-0"
                          onClick={exportPolicy}
                          aria-label="Export as .cedar file"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </Button>
                      } />
                      <TooltipContent side="bottom">Export as .cedar file</TooltipContent>
                    </Tooltip>
                  )}

                </div>
              </div>
              {isPlaceholderSelected && (
                <p
                  role="note"
                  data-testid="policy-placeholder-note"
                  className={cn("mt-2 flex items-start gap-2 rounded-md border px-2.5 py-1.5 text-body", intentClasses("warn"))}
                >
                  <AlertCircle className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                  <span>
                    This is the project&apos;s placeholder agent. The device enforces the device agent&apos;s
                    policy, so changes here don&apos;t take effect on the device.
                  </span>
                </p>
              )}
            </CardHeader>

            {/* Editor body */}
            <CardContent className="flex-1 p-0 flex flex-col">
              {!selectedAgentId ? (
                /* Empty state. Three small cards: pick (primary affordance),
                   permit/forbid quick reference, coverage delta (links to
                   Analytics tab). */
                <div className="flex-1 flex flex-col items-stretch gap-4 p-6">
                  <div>
                    <p className="text-sm font-medium">Pick an agent to view its policy.</p>
                    <p className="text-body text-muted-foreground mt-1 max-w-md">
                      Policies decide which actions an agent may take, against which resources.
                      Saved policies hot-reload onto the running gateway in under 30 seconds.
                    </p>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 mt-1">
                    <div className="border border-border p-3 space-y-1">
                      <div className="flex items-center gap-1.5 text-meta font-mono text-muted-foreground">
                        <FileCode2 className="h-3 w-3" />
                        coverage
                      </div>
                      <p className="text-2xl font-bold tabular-nums">{coveragePct}%</p>
                      <p className="text-meta text-muted-foreground">
                        {agentsActuallyCovered.length} of {countedAgents.length} agents have a policy
                      </p>
                    </div>
                    <div className="border border-border p-3 space-y-1">
                      <div className="flex items-center gap-1.5 text-meta font-mono text-muted-foreground">
                        <BarChart3 className="h-3 w-3" />
                        agents
                      </div>
                      <p className="text-2xl font-bold tabular-nums">{agents.length}</p>
                      <p className="text-meta text-muted-foreground">
                        registered · {agents.filter(a => !isTestFixture(a.name)).length} production
                      </p>
                    </div>
                    <div className="border border-border p-3 space-y-1">
                      <div className="flex items-center gap-1.5 text-meta font-mono text-muted-foreground">
                        <FileCode2 className="h-3 w-3" />
                        policies
                      </div>
                      <p className="text-2xl font-bold tabular-nums">{policiesListData?.total ?? 0}</p>
                      <p className="text-meta text-muted-foreground">
                        files · {globalPolicies.length} global · {agentPolicies.length} per-agent
                      </p>
                    </div>
                  </div>
                  <div className="border border-border p-3 mt-2 font-mono text-meta leading-relaxed text-muted-foreground">
                    <span className="text-fg-tertiary">{"// quick reference"}</span><br />
                    <span className="text-emerald-400/80">permit</span>(principal == Lupid::Agent::&quot;…&quot;, action, resource);<br />
                    <span className="text-rose-400/80">forbid</span>(principal, action == Lupid::Action::&quot;tool:write&quot;, resource);
                  </div>
                </div>
              ) : policyLoading ? (
                <div className="p-4 space-y-2">
                  <Skeleton className="h-4 w-3/4" />
                  <Skeleton className="h-4 w-1/2" />
                  <Skeleton className="h-4 w-5/6" />
                  <Skeleton className="h-4 w-2/3" />
                  <Skeleton className="h-4 w-4/5" />
                </div>
              ) : policyError ? (
                <div className="flex-1 flex flex-col items-center justify-center gap-3 py-16 px-8 text-center" data-testid="policy-load-error">
                  <XCircle className="size-6 text-[color:var(--status-danger-fg)]" aria-hidden />
                  <p className="text-body font-medium text-foreground">Couldn&apos;t load policies.</p>
                  <p className="text-meta text-fg-secondary max-w-md">
                    This is usually temporary. Retry; if it keeps failing, ask an admin to force-reload policies.
                  </p>
                  <Button variant="outline" size="sm" onClick={() => refetchPolicy()}>Retry</Button>
                </div>
              ) : view === "summary" ? (
                /* ── W4-T1 Summary view: plain language first ── */
                <div className="flex flex-col flex-1 gap-4 p-4" data-testid="policy-summary-view">
                  {renderShellNotices(false)}
                  {queuedRevisionId && (
                    <div
                      role="status"
                      data-testid="policy-queued-banner"
                      className={cn("flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border px-3 py-2 text-body", intentClasses("pending"))}
                    >
                      <Clock className="h-3.5 w-3.5 shrink-0" />
                      <span className="font-medium">Policy queued — pending approval, not yet enforced.</span>
                      <Link
                        href={`${base}/revisions/${queuedRevisionId}`}
                        className="font-medium underline underline-offset-2"
                        data-testid="policy-queued-banner-link"
                      >
                        View in Revisions
                      </Link>
                    </div>
                  )}
                  {!policyData?.policy && !isDirty && (
                    <div className={cn("rounded-md border px-3 py-2 text-body", intentClasses("warn"))}>
                      <p>No policy file found for this agent yet. Add a rule in the guided builder, or write one in the Cedar view.</p>
                      {otherAgentPolicyIds.length > 0 && (
                        <div className="mt-2 flex flex-wrap items-center gap-2 text-meta">
                          <span>This project has policies on other agents:</span>
                          {otherAgentPolicyIds.map((id) => (
                            <Button
                              key={id}
                              variant="outline"
                              size="sm"
                              className="h-6 text-xs"
                              data-testid={`open-agent-policy-${id}`}
                              onClick={() => selectAgent(id)}
                            >
                              {agentLabel(id, id.slice(0, 8))}
                            </Button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                  <EffectiveAccessCard
                    text={isDirty ? policyText : (policyData?.policy ?? "")}
                    isDraft={isDirty}
                    onViewInCedar={viewInCedar}
                  />
                  {renderSaveFeedback(false)}
                  <AlsoEnforcedStrip
                    tenantId={project.tenant_id}
                    base={base}
                    effectiveAddons={effectiveAddons}
                    className="border-t border-border pt-3"
                  />
                </div>
              ) : (
                <div className="flex flex-col flex-1">
                  {renderShellNotices(true)}
                  {queuedRevisionId && (
                    <div className="px-4 pt-3">
                      <div
                        role="status"
                        data-testid="policy-queued-banner"
                        className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-none border border-amber-400/30 bg-amber-400/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400"
                      >
                        <Clock className="h-3.5 w-3.5 shrink-0" />
                        <span className="font-medium">
                          Policy queued — pending approval, NOT yet enforced.
                        </span>
                        <Link
                          href={`${base}/revisions/${queuedRevisionId}`}
                          className="font-medium underline underline-offset-2 hover:text-amber-800 dark:hover:text-amber-300"
                          data-testid="policy-queued-banner-link"
                        >
                          View in Revisions
                        </Link>
                      </div>
                    </div>
                  )}
                  {!policyData?.policy && (
                    <div className="px-4 pt-3">
                      <p className="text-xs bg-amber-400/10 border border-amber-400/20 text-amber-400 dark:text-amber-400 rounded-none px-3 py-2">
                        No policy file found for this agent — write a policy below and save to create it.
                      </p>
                      {otherAgentPolicyIds.length > 0 && (
                        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                          <span>This project has policies on other agents:</span>
                          {otherAgentPolicyIds.map((id) => (
                            <Button
                              key={id}
                              variant="outline"
                              size="sm"
                              className="h-6 text-xs"
                              data-testid={`open-agent-policy-${id}`}
                              onClick={() => selectAgent(id)}
                            >
                              {agentLabel(id, id.slice(0, 8))}
                            </Button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                  {noteLines > 0 && (
                    /* W4-T1: the leading `//` notes block is folded by
                       default (display only — the saved text is unchanged).
                       W5P-T7: only the HEADER block folds (comments further
                       down stay inline, next to the rules they explain), so
                       the label says "header notes" rather than implying
                       every comment is hidden. W6P-T6: and it names how many
                       comment lines further down are NOT folded. */
                    <div className="flex w-full flex-wrap items-center justify-between gap-x-3 gap-y-0.5 border-b border-border/60 bg-muted/20 px-3 py-1.5 text-meta">
                      <button
                        type="button"
                        onClick={() => {
                          // FR-T7: re-derive the fold from the current text
                          // (the header may have been edited while open).
                          setFoldCount(leadingNoteLines(policyText))
                          setNotesOpen(!notesOpen)
                        }}
                        aria-expanded={notesOpen}
                        data-testid="policy-notes-toggle"
                        className="flex items-center gap-1.5 text-left text-fg-secondary hover:text-foreground"
                      >
                        {notesOpen ? <ChevronUp className="size-3.5" aria-hidden /> : <ChevronDown className="size-3.5" aria-hidden />}
                        {notesOpen ? "Hide header notes" : `Show ${noteLines} ${noteLines === 1 ? "line" : "lines"} of header notes`}
                      </button>
                      {bodyCommentLines > 0 && (
                        <span className="text-fg-tertiary" data-testid="policy-notes-inline-count">
                          {bodyCommentLines === 1
                            ? "1 comment line further down stays visible"
                            : `${bodyCommentLines} comment lines further down stay visible`}
                        </span>
                      )}
                    </div>
                  )}
                  {/* W6-T6 (UX-41): highlighted editor (no new dependency). The
                      test-ids, id/name and aria-label stay on the textarea;
                      the gutter shows real line numbers even when the
                      header notes are folded, so server errors line up. */}
                  <CedarCodeEditor
                    ref={editorRef}
                    diagnostics={editorDiagnostics}
                    lineOffset={foldNotes ? noteLines : 0}
                    id="policy-cedar-editor"
                    name="policy-cedar-editor"
                    aria-label="Cedar policy"
                    value={visibleText}
                    // R95-11 — Cedar is code: no spell-check squiggles under
                    // every action ID, no mobile auto-correct/capitalize.
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    // Long lines scroll sideways instead of wrapping mid-token.
                    wrap="off"
                    data-testid="policy-cedar-editor"
                    onChange={(e) => {
                      setPolicyText(hiddenPrefix + e.target.value)
                      setIsDirty(true)
                      if (saveError) setSaveError(null)
                      // Resuming edits supersedes the queued revision — drop
                      // the pending-approval banner so it can't go stale.
                      if (queuedRevisionId) setQueuedRevisionId(null)
                    }}
                    className="flex-1 min-h-[320px]"
                    plainClassName="flex-1 font-mono text-xs leading-[18px] whitespace-pre overflow-x-auto border-0 rounded-none resize-none min-h-[320px] focus-visible:ring-0 focus-visible:ring-offset-0"
                    placeholder={[
                      `// Policy for ${selectedAgent?.name ?? selectedAgentId}`,
                      ``,
                      `permit(`,
                      `  principal == Agentum::Agent::"${selectedAgentId}",`,
                      `  action == Agentum::Action::"http.get",`,
                      `  resource`,
                      `);`,
                      ``,
                      `forbid(`,
                      `  principal == Agentum::Agent::"${selectedAgentId}",`,
                      `  action in [Agentum::Action::"tool:write"],`,
                      `  resource is Agentum::Resource`,
                      `);`,
                    ].join("\n")}
                  />
                  {/* Status bar */}
                  <div className="flex items-center gap-4 px-3 py-1.5 border-t border-border bg-muted/30">
                    <span className="text-body text-muted-foreground font-mono tabular-nums">
                      {lineCount} {lineCount === 1 ? "line" : "lines"}
                    </span>
                    <span className="text-body text-muted-foreground font-mono tabular-nums">
                      {charCount} chars
                    </span>
                    <span className="text-body text-muted-foreground ml-auto">Policy Language</span>
                  </div>
                  {renderSaveFeedback(true)}
                </div>
              )}
            </CardContent>
          </Card>

          {/* ── RIGHT: Tabbed panel (4/12) — simulator/files/analytics ──── */}
          <div
            ref={rightPanelRef}
            tabIndex={-1}
            className={cn("scroll-mt-24 outline-none focus-visible:ring-2 focus-visible:ring-ring/60 rounded-lg", isEndpointProject ? "xl:col-span-4" : "lg:col-span-4")}
          >
            <Tabs value={rightTab} onValueChange={(v) => setRightTab(String(v))}>
              <Card className="flex flex-col">
                {/* Tab header */}
                <CardHeader className="pb-0 pt-0 px-0 border-b border-border">
                  {/* W1P-T4: the 4/12 column at 1440px (sidebar docked) is
                      ~335px of header width, narrower than the three
                      icon+label tabs at their old px-3 padding — CardHeader
                      is a grid so the list widened past the card and the
                      card's overflow-hidden clipped "Analytics" to "An".
                      min-w-0 keeps the list inside the card, compact px-2
                      triggers + icon hiding below a 400px header (container
                      query on CardHeader's @container/card-header) make all
                      three fit on one row, and flex-wrap/h-auto keep every
                      tab visible + clickable if a narrower column ever
                      recurs. */}
                  <TabsList
                    variant="line"
                    className="w-full min-w-0 h-auto flex-wrap justify-start px-3 pt-3 gap-0 rounded-none"
                    data-testid="policies-tab-list"
                  >
                    {isEndpointProject && (
                      <TabsTrigger value="shell" className="rounded-none flex-none text-body gap-1.5 px-2 pb-2.5" data-testid="policies-tab-shell">
                        <Terminal className="h-3 w-3 @max-[400px]/card-header:hidden" />
                        Shell commands
                      </TabsTrigger>
                    )}
                    {/* P-4: the generic Simulator only offers http/mcp/tool:read
                        /tool:write actions — none of which apply to an endpoint
                        agent's Cedar (shell allow-list) — and duplicates the
                        Shell commands tab's "Test a command", which already
                        covers this for endpoint projects. Hide it there rather
                        than teach it a `tool:bash:<bin>` action shape nothing
                        else uses. */}
                    {!isEndpointProject && (
                      <TabsTrigger value="simulator" className="rounded-none flex-none text-body gap-1.5 px-2 pb-2.5">
                        <Play className="h-3 w-3 @max-[400px]/card-header:hidden" />
                        Simulator
                      </TabsTrigger>
                    )}
                    <TabsTrigger value="files" className="rounded-none flex-none text-body gap-1.5 px-2 pb-2.5">
                      <FileCode2 className="h-3 w-3 @max-[400px]/card-header:hidden" />
                      Files
                      {policyBadgeCount > 0 && (
                        <Badge
                          variant="secondary"
                          className="rounded-none ml-1 h-4 min-w-4 px-1 text-body tabular-nums"
                        >
                          {policyBadgeCount}
                        </Badge>
                      )}
                    </TabsTrigger>
                    <TabsTrigger value="analytics" className="rounded-none flex-none text-body gap-1.5 px-2 pb-2.5" data-testid="policies-tab-coverage">
                      <BarChart3 className="h-3 w-3 @max-[400px]/card-header:hidden" />
                      Coverage
                    </TabsTrigger>
                  </TabsList>
                </CardHeader>

                {/* ── Shell commands tab (endpoint agents only, m-4) ─────── */}
                {isEndpointProject && (
                <TabsContent value="shell">
                  <CardContent className="pt-4">
                    {selectedAgentId ? (
                      <ShellCommandsTab
                        wsId={project.workspace_id}
                        pId={project.project_id}
                        agentId={selectedAgentId}
                        agentName={selectedAgent ? agentDisplayName(selectedAgent.name) : undefined}
                        livePolicy={policyData ? (policyData.policy ?? null) : null}
                        policyLoading={policyLoading}
                        editorDraft={isDirty ? policyText : null}
                        editorDirty={isDirty}
                        onSubmitted={handleStructuredSubmit}
                      />
                    ) : (
                      <p className="text-sm text-muted-foreground">Select an agent first.</p>
                    )}
                  </CardContent>
                </TabsContent>
                )}

                {/* ── Simulator tab (P-4: hidden for endpoint projects — see
                    the TabsTrigger above) ──────────────────────────────── */}
                {!isEndpointProject && (
                  <TabsContent value="simulator" keepMounted>
                    <CardContent className="pt-4">
                      {/* W6-T6 (UX-44): the simulator reads as a sentence; see
                          components/policies/policy-simulator.tsx. keepMounted:
                          it owns its fields, result and history (they used to
                          live on this page), so they survive tab switches. */}
                      <PolicySimulator
                        workspaceId={project.workspace_id}
                        projectId={project.project_id}
                        tenantId={project.tenant_id}
                        agentId={selectedAgentId}
                        agents={agents}
                        savedPolicyText={policyData?.policy ?? undefined}
                        draftText={isDirty ? policyText : undefined}
                        canTestDraft={isAdmin}
                      />
                    </CardContent>
                  </TabsContent>
                )}

                {/* ── Policy Files tab ───────────────────────────────────── */}
                <TabsContent value="files">
                  <CardContent className="pt-4 space-y-3">

                    {/* Search */}
                    <div className="relative">
                      <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground pointer-events-none" />
                      <Input
                        id="policy-file-search"
                        name="policy-file-search"
                        aria-label="Search policy files"
                        value={fileSearch}
                        onChange={(e) => setFileSearch(e.target.value)}
                        placeholder="Search policy files…"
                        className="rounded-none h-8 text-xs pl-8"
                      />
                    </div>

                    {/* Sort + Filter controls */}
                    <div className="flex items-center gap-2">
                      {/* Sort */}
                      <Select value={sortBy} onValueChange={(v) => setSortBy(v as SortKey)}>
                        <SelectTrigger className="rounded-none h-7 text-body flex-1 gap-1">
                          <ArrowUpDown className="h-3 w-3 text-muted-foreground shrink-0" />
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="name-asc" className="text-xs">Name A→Z</SelectItem>
                          <SelectItem value="name-desc" className="text-xs">Name Z→A</SelectItem>
                          <SelectItem value="size-asc" className="text-xs">Smallest first</SelectItem>
                          <SelectItem value="size-desc" className="text-xs">Largest first</SelectItem>
                        </SelectContent>
                      </Select>

                      {/* File type filter */}
                      <div className="flex rounded-none border border-border overflow-hidden shrink-0">
                        {(["all", "agent", "global"] as FileTypeFilter[]).map(f => (
                          <button
                            key={f}
                            type="button"
                            onClick={() => setFileTypeFilter(f)}
                            className={[
                              "text-body px-2 py-1 capitalize transition-colors cursor-pointer",
                              fileTypeFilter === f
                                ? "bg-primary/10 text-primary font-medium"
                                : "text-muted-foreground hover:text-foreground hover:bg-muted/40",
                            ].join(" ")}
                          >
                            {f}
                          </button>
                        ))}
                      </div>
                    </div>

                    {/* File list */}
                    <div className="space-y-1 max-h-[440px] overflow-y-auto pr-0.5">
                      {policiesListLoading ? (
                        <div className="space-y-1.5">
                          {[...Array(5)].map((_, i) => (
                            <Skeleton key={i} className="h-[52px] w-full rounded-none" />
                          ))}
                        </div>
                      ) : filteredPolicies.length === 0 ? (
                        <div className="flex flex-col items-center justify-center py-12 gap-2 text-center">
                          <FileCode2 className="h-8 w-8 text-fg-tertiary" />
                          <p className="text-sm text-muted-foreground">
                            {fileSearch ? "No matching policy files" : "No policy files loaded"}
                          </p>
                          {fileSearch && (
                            <Button
                              variant="ghost"
                              size="sm"
                              className="text-xs"
                              onClick={() => setFileSearch("")}
                            >
                              Clear search
                            </Button>
                          )}
                        </div>
                      ) : (
                        filteredPolicies.map((p) => {
                          const isUuid = UUID_CEDAR_RE.test(p.name)
                          const idPart = p.name.replace(/\.cedar$/, "")
                          const matchedAgent = isUuid
                            ? agents.find(a => a.agent_id === idPart)
                            : null
                          const isActive = idPart === selectedAgentId

                          // Shared inner content for the file row button
                          const innerContent = (
                            <>
                              <div
                                className={[
                                  "h-8 w-8 rounded-none flex items-center justify-center shrink-0",
                                  isActive ? "bg-primary/15" : "bg-muted",
                                ].join(" ")}
                              >
                                <FileCode2
                                  className={[
                                    "h-4 w-4",
                                    isActive ? "text-primary" : "text-muted-foreground",
                                  ].join(" ")}
                                />
                              </div>
                              <div className="flex-1 min-w-0">
                                <div className="flex items-center gap-1.5 mb-0.5">
                                  <span className="text-xs font-medium text-fg-secondary truncate">
                                    {matchedAgent ? agentDisplayName(matchedAgent.name) : idPart}
                                  </span>
                                  {isActive && (
                                    <Badge
                                      variant="outline"
                                      className="text-body text-primary border-primary/30 bg-primary/5 h-4 px-1.5 shrink-0 leading-none"
                                    >
                                      editing
                                    </Badge>
                                  )}
                                  {!isUuid && (
                                    <Badge
                                      variant="outline"
                                      className="text-body text-muted-foreground h-4 px-1.5 shrink-0 leading-none"
                                    >
                                      global
                                    </Badge>
                                  )}
                                </div>
                                <span className="text-body text-muted-foreground font-mono truncate block">
                                  {p.name}
                                </span>
                              </div>
                              {/* use formatBytes to show "0 B" instead of "0.0 KB" */}
                              <span className="text-body text-muted-foreground tabular-nums shrink-0 font-mono">
                                {formatBytes(p.size_bytes)}
                              </span>
                            </>
                          )

                          // Wrap global policy rows in a Tooltip explaining why they're read-only.
                          // Uses render= prop pattern (TooltipTrigger doesn't support asChild in this codebase).
                          if (!isUuid) {
                            return (
                              <Tooltip key={p.name}>
                                <TooltipTrigger render={
                                  <button
                                    type="button"
                                    disabled
                                    className="w-full flex items-center gap-3 px-3 py-2.5 rounded-none border text-left bg-muted/30 border-border cursor-default opacity-80"
                                  >
                                    {innerContent}
                                  </button>
                                } />
                                <TooltipContent side="left" className="max-w-[200px] text-center">
                                  Global policies apply to all agents and cannot be edited here
                                </TooltipContent>
                              </Tooltip>
                            )
                          }

                          // Agent-policy rows switch the editor to that agent
                          // (endpoint projects keep their live policy on the
                          // device agent, not the project agent). The active
                          // agent's row carries the "editing" badge.
                          return (
                            <button
                              type="button"
                              key={p.name}
                              data-testid={`policy-file-row-${p.name}`}
                              data-active={isActive ? "true" : "false"}
                              aria-pressed={isActive}
                              onClick={() => selectAgent(idPart)}
                              className={cn(
                                "w-full flex items-center gap-3 px-3 py-2.5 rounded-none border text-left",
                                isActive
                                  ? "bg-primary/5 border-primary/25 ring-1 ring-primary/20"
                                  : "bg-muted/30 border-border hover:bg-muted/50 cursor-pointer",
                              )}
                            >
                              {innerContent}
                            </button>
                          )
                        })
                      )}
                    </div>

                    {/* Footer count */}
                    {!policiesListLoading && (policiesListData?.total ?? 0) > 0 && (
                      <p className="text-body text-muted-foreground text-center pt-1 border-t border-border">
                        {isFiltered
                          ? `${filteredPolicies.length} of ${policiesListData?.total} files`
                          : `${policiesListData?.total} file${(policiesListData?.total ?? 0) !== 1 ? "s" : ""} active`}
                      </p>
                    )}
                  </CardContent>
                </TabsContent>

                {/* ── Analytics tab ──────────────────────────────────────── */}
                <TabsContent value="analytics">
                  <CardContent className="pt-4 space-y-4">

                    {/* Coverage uses actual registered-agent intersection (not orphaned file count) */}
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-body font-medium">Agent Policy Coverage</span>
                        <span className="text-xs font-mono text-muted-foreground" data-testid="coverage-ratio">
                          {agentsActuallyCovered.length} / {countedAgents.length}
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-muted overflow-hidden">
                        <div
                          data-testid="coverage-bar"
                          className="h-full rounded-full bg-primary transition-all"
                          style={{ width: `${coveragePct}%` }}
                        />
                      </div>
                      <p className="text-body text-muted-foreground" data-testid="coverage-summary">
                        {coveragePct}% of registered agents have a policy file
                        {placeholderAgents.length > 0 && (
                          <span className="text-muted-foreground/80">
                            {" "}· not counted: {placeholderAgents.length} placeholder
                          </span>
                        )}
                      </p>
                    </div>

                    {/* File type breakdown */}
                    <div className="grid grid-cols-2 gap-2">
                      <div className="rounded-none border border-border bg-muted/20 p-3 space-y-0.5">
                        <p className="text-xl font-bold tabular-nums">{agentPolicies.length}</p>
                        <p className="text-body text-muted-foreground">Agent policies</p>
                      </div>
                      <div className="rounded-none border border-border bg-muted/20 p-3 space-y-0.5">
                        <p className="text-xl font-bold tabular-nums">{globalPolicies.length}</p>
                        <p className="text-body text-muted-foreground">Global policies</p>
                      </div>
                    </div>

                    {/* Agents without policy */}
                    {agentsWithoutPolicy.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="flex items-center gap-1.5">
                          <AlertCircle className="h-3 w-3 text-amber-400" />
                          <span className="text-xs font-medium text-amber-400 dark:text-amber-400">
                            {agentsWithoutPolicy.length} agent{agentsWithoutPolicy.length !== 1 ? "s" : ""} without policy
                          </span>
                        </div>
                        {/* Informational only. These agents live in other
                            projects across the workspace; the editor is fixed
                            to this project's agent, so there is no in-page
                            switch to perform. Rendered as non-interactive
                            labels (no fake clickability). */}
                        <div className="space-y-1 max-h-[120px] overflow-y-auto">
                          {agentsWithoutPolicy.map(a => (
                            <div
                              key={a.agent_id}
                              data-testid={`agent-without-policy-${a.agent_id}`}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-none border border-amber-400/15 bg-amber-400/5 text-left"
                            >
                              <span className="text-body font-medium text-fg-secondary truncate flex-1">
                                {agentDisplayName(a.name)}
                              </span>
                              <span className="text-body text-muted-foreground font-mono shrink-0">
                                {a.agent_id.slice(0, 8)}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {placeholderAgents.length > 0 && (
                      <div className="space-y-1" data-testid="coverage-placeholder-agents">
                        {placeholderAgents.map(a => (
                          <div
                            key={a.agent_id}
                            data-testid={`agent-placeholder-${a.agent_id}`}
                            className="flex items-center gap-2 px-2.5 py-1.5 rounded-none border border-border bg-muted/20"
                          >
                            <span className="text-body text-fg-secondary truncate flex-1">{agentDisplayName(a.name)}</span>
                            <StatusBadge intent="neutral" label="Not enforced (placeholder)" />
                          </div>
                        ))}
                      </div>
                    )}

                    {agentsWithoutPolicy.length === 0 && countedAgents.length > 0 && (
                      <div
                        className="flex items-center gap-2 px-3 py-2 rounded-none bg-green-400/5 border border-green-400/20"
                        data-testid="coverage-all-covered"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400 shrink-0" />
                        <span className="text-xs text-emerald-700 dark:text-emerald-400">
                          All {placeholderAgents.length > 0 ? "counted " : ""}agents have a policy file
                        </span>
                      </div>
                    )}

                    {/* Top 5 largest policies */}
                    {top5Largest.length > 0 && (
                      <div className="space-y-1.5">
                        <span className="text-xs font-medium">Largest Policy Files</span>
                        <div className="space-y-1">
                          {top5Largest.map((p, i) => {
                            const isUuid = UUID_CEDAR_RE.test(p.name)
                            const idPart = p.name.replace(/\.cedar$/, "")
                            const matchedAgent = isUuid ? agents.find(a => a.agent_id === idPart) : null
                            const maxSize = top5Largest[0].size_bytes
                            const pct = maxSize > 0 ? (p.size_bytes / maxSize) * 100 : 0
                            return (
                              <div key={p.name} className="space-y-0.5">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-body text-fg-secondary truncate flex-1">
                                    {i + 1}. {matchedAgent ? matchedAgent.name : p.name}
                                  </span>
                                  {/* use formatBytes here too */}
                                  <span className="text-body text-muted-foreground font-mono tabular-nums shrink-0">
                                    {formatBytes(p.size_bytes)}
                                  </span>
                                </div>
                                <div className="h-1 rounded-full bg-muted overflow-hidden">
                                  <div
                                    className="h-full rounded-full bg-primary/40 transition-all"
                                    style={{ width: `${pct}%` }}
                                  />
                                </div>
                              </div>
                            )
                          })}
                        </div>
                      </div>
                    )}

                    {policiesListLoading && (
                      <div className="space-y-2">
                        <Skeleton className="h-4 w-full" />
                        <Skeleton className="h-4 w-3/4" />
                        <Skeleton className="h-4 w-1/2" />
                      </div>
                    )}
                  </CardContent>
                </TabsContent>

              </Card>
            </Tabs>
          </div>

        </div>
      </div>
    </TooltipProvider>
  )
}

export default function PoliciesPage() {
  // Every project is created with its agent atomically, so `agent_id` is
  // always present; `?? ""` is a dead-but-safe narrowing fallback.
  const { project } = useProjectContext()
  return <PoliciesPageInner agentId={project.agent_id ?? ""} />
}
