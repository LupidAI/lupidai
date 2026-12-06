"use client"
/**
 * Agent page (UX overhaul W5-T1 — UX-48, UX-27, UX-55, UX-13).
 *
 * One page about the agent's identity and configuration:
 *
 *   - Tabs: Overview · Capabilities · (Customers) · Credentials · Identity
 *     schema. The old Users / Sessions (raw) / Audit tabs were copies of the
 *     project pages; their URLs (`?tab=users|sessions|audit`) now redirect to
 *     those pages filtered to this agent, and `?tab=reach` lands on the
 *     Overview "Locations" card (`#locations`).
 *   - Overview: deep links (activity, sessions, end users) → StatTiles
 *     (tools observed, MCP granted, drift to review, posture) → the notices
 *     that apply → one "Tools & MCP" card with a segmented control
 *     (Declared · Granted · Observed · Review drift) → governance posture →
 *     "Data protection" (agent DLP row) → purpose, data classes → Locations.
 *     An endpoint project's declared agent shows no Sessions / End users
 *     links unless its schema declares a scoping dimension.
 *   - Sidebar: status, name, details (ID with copy), "Edit agent" and one
 *     "Actions" menu that holds every lifecycle and credential action. Each
 *     destructive item confirms through `ConfirmActionDialog`.
 *   - An endpoint project's declared agent is not the enforced principal:
 *     it gets a read-only summary card with "Go to devices", and its
 *     lifecycle and credential actions are hidden.
 */
import { useEffect, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter, useSearchParams } from "next/navigation"
import { toast } from "sonner"
import {
  ArrowRight,
  Check,
  ChevronDown,
  Copy,
  Database,
  FileText,
  KeyRound,
  MoreHorizontal,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  ShieldAlert,
  Siren,
  Wrench,
  Zap,
} from "lucide-react"
import Link from "next/link"
import { ColumnDef } from "@tanstack/react-table"

import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { CopyValueButton, KeyValueList } from "@/components/ui/key-value-list"
import { StatTile, type StatIntent } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { SectionCard } from "@/components/section-card"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { EditAgentSheet } from "@/components/edit-agent-sheet"
import { BrandIcon } from "@/components/brand/brand-icon"
import { AgentCapabilitiesPanel } from "@/components/agent-capabilities-panel"
import { CapabilityManager } from "@/components/capabilities/capability-manager"
import { InterceptionHealthPanel } from "@/components/interception-health-panel"
import { EngineHealthPanel } from "@/components/engine-health-panel"
import { AgentReachPanel } from "@/components/agent-reach-panel"
import { AgentSchemaPanel } from "@/components/agent-schema-panel"
import { CustomersTab } from "@/components/agent/customers-tab"
import { HitlCapabilityBadge } from "@/components/agent/hitl-capability-badge"
import { DeclaredReachPanel } from "@/components/agent/declared-reach-panel"
import { GrantedMcpPanel } from "@/components/agent/granted-mcp-panel"
import { ObservedToolsPanel } from "@/components/agent/observed-tools-panel"
import { PromoteCandidatesPanel } from "@/components/agent/promote-candidates-panel"
import { GovernancePostureCard } from "@/components/agent/governance-posture-card"
import { DlpConfigControl } from "@/components/agent/dlp-config-control"
import { AgentNoPolicyBanner } from "@/components/agent/agent-no-policy-banner"
import {
  McpPromotePanel,
  groupMcpCandidatesByServer,
  mcpServerCandidatesQueryKey,
} from "@/components/agent/mcp-promote-panel"
import {
  EndpointAgentNotice,
  agentPageHref,
  agentTabHref,
  endpointAgentRole,
} from "@/components/agent/endpoint-agent-identity"
import { DataTable } from "@/components/data-table"
import { PermissionGate } from "@/components/permission-gate"
import { useProjectContext } from "@/contexts/project-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { useAuth } from "@/hooks/use-auth"
import { fetchLiveAgentSchema } from "@/hooks/use-schema-dimensions"
import { useObservedToolCalls } from "@/hooks/use-observed-tool-calls"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { humanizeIdentifier, humanizeRole, sentenceCase } from "@/lib/humanize"
import { cn } from "@/lib/utils"
import type { AgentStatus, ApiKeyRecord, LeaseRecord } from "@/lib/types"

// ─── Status ───────────────────────────────────────────────────────────────────

const AGENT_STATUS: Record<AgentStatus, { intent: StatIntent; label: string }> = {
  active:         { intent: "ok",      label: "Active" },
  inactive:       { intent: "neutral", label: "Inactive" },
  provisioning:   { intent: "info",    label: "Provisioning" },
  suspended:      { intent: "warn",    label: "Suspended" },
  quarantined:    { intent: "danger",  label: "Quarantined" },
  decommissioned: { intent: "neutral", label: "Decommissioned" },
}

function agentStatus(status: string): { intent: StatIntent; label: string } {
  return AGENT_STATUS[status as AgentStatus] ?? { intent: "neutral", label: sentenceCase(status) }
}

const FW_COLORS: Record<string, { bg: string; text: string }> = {
  langchain:  { bg: "bg-emerald-500/15", text: "text-emerald-700 dark:text-emerald-400" },
  langgraph:  { bg: "bg-teal-500/15",    text: "text-teal-700 dark:text-teal-400"   },
  autogen:    { bg: "bg-violet-500/15",  text: "text-violet-700 dark:text-violet-400" },
  crewai:     { bg: "bg-orange-500/15",  text: "text-orange-700 dark:text-orange-400" },
  openai:     { bg: "bg-sky-500/15",     text: "text-sky-700 dark:text-sky-400"   },
  anthropic:  { bg: "bg-amber-500/15",   text: "text-amber-700 dark:text-amber-400"  },
  llamaindex: { bg: "bg-pink-500/15",    text: "text-pink-700 dark:text-pink-400"   },
  haystack:   { bg: "bg-cyan-500/15",    text: "text-cyan-700 dark:text-cyan-400"   },
}
function fwStyle(framework: string) {
  const key = framework.toLowerCase().replace(/[-_\s.]/g, "")
  return FW_COLORS[key] ?? { bg: "bg-surface-2", text: "text-fg-secondary" }
}

/** Posture tile value + colour. `null` posture follows the project/gateway mode. */
function postureTile(posture: string | null | undefined): { value: string; intent: StatIntent; caption: string } {
  if (posture === "enforce") return { value: "Enforce", intent: "ok", caption: "Blocks undeclared tools" }
  if (posture === "observe") return { value: "Observe", intent: "info", caption: "Records, never blocks" }
  return { value: "Inherit", intent: "neutral", caption: "Follows the project mode" }
}

// ─── Vault lease columns ──────────────────────────────────────────────────────

const credentialColumns: ColumnDef<LeaseRecord>[] = [
  {
    accessorKey: "service_name",
    header: "Service",
    cell: ({ row }) => <span className="text-body font-medium text-foreground">{row.original.service_name}</span>,
  },
  {
    accessorKey: "cred_type",
    header: "Type",
    cell: ({ row }) => <Badge variant="outline">{sentenceCase(row.original.cred_type)}</Badge>,
  },
  {
    accessorKey: "backend",
    header: "Backend",
    cell: ({ row }) => <span className="text-meta text-fg-secondary">{row.original.backend}</span>,
  },
  {
    accessorKey: "issued_at",
    header: "Issued",
    cell: ({ row }) => (
      <span className="text-meta tabular-nums text-fg-secondary" title={fmtDateTime(row.original.issued_at)}>
        {fmtRelative(row.original.issued_at)}
      </span>
    ),
  },
  {
    accessorKey: "expires_at",
    header: "Expires",
    cell: ({ row }) => (
      <span className="text-meta tabular-nums text-fg-secondary">{fmtDateTime(row.original.expires_at)}</span>
    ),
  },
  {
    accessorKey: "status",
    header: "Status",
    cell: ({ row }) => <StatusBadge domain="lease_state" value={row.original.status} />,
  },
]

const UUID_SUFFIXED_LABEL = /^([a-z][a-z0-9_-]*):([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/**
 * Human label for an API key row: its label, never a bare UUID.
 * System-minted labels like `engine-audit:<uuid>` read "Engine audit key (7cad6a4c)".
 */
function apiKeyLabel(k: Pick<ApiKeyRecord, "label" | "email">): string {
  const label = k.label?.trim()
  if (!label) return `Key for ${k.email}`
  const m = UUID_SUFFIXED_LABEL.exec(label)
  if (m) return `${sentenceCase(m[1].replace(/[-_]/g, " "))} key (${m[2]})`
  return label
}

// ─── Tabs ─────────────────────────────────────────────────────────────────────

// NOTE — when adding a new tab, keep in sync: `VALID_TABS`, the `tabs` array
// in the render, the `{activeTab === "<key>" && …}` block and any
// `enabled: activeTab === "<key>"` query guard.
const VALID_TABS = ["overview", "capabilities", "customers", "credentials", "schema"] as const
type TabKey = typeof VALID_TABS[number]

/**
 * Former tabs that now live elsewhere (UX-48). Old links keep working:
 * users / sessions / audit open the project page filtered to this agent;
 * reach opens the Overview "Locations" card.
 */
const LEGACY_TAB_PAGES = { users: "users", sessions: "sessions", audit: "audit" } as const

const TOOLS_VIEWS = ["declared", "granted", "observed", "drift"] as const
type ToolsView = typeof TOOLS_VIEWS[number]

// LOG-R3d — the customer-identity dimension names the Customers tab may list
// by. Kept in sync with the Rust `CUSTOMER_TIER_DIMENSIONS`; the backend audit
// fallback serves each of these (`derived_customer` = email-derived).
const CUSTOMER_TIER_DIMENSIONS = ["customer_id", "derived_customer", "customer"]

type ConfirmKind = "suspend" | "quarantine" | "kill" | "activate" | "rotate"

export default function AgentDetailPage() {
  const { project, effectiveAddons } = useProjectContext()
  const { isAdmin, isOperator } = useAuth()
  const router = useRouter()
  const searchParams = useSearchParams()
  const tabParam = searchParams?.get("tab") ?? undefined
  const viewParam = searchParams?.get("view") ?? undefined
  // D-2: `?agent=<id>` opens that agent of this project (e.g. a device agent
  // on an endpoint project) instead of the project's declared agent. The
  // project-scoped GET below 404s for an agent outside this project.
  const requestedAgentId = searchParams?.get("agent") || null
  const id = requestedAgentId ?? project.agent_id ?? ""
  const wsId = project.workspace_id
  const pId = project.project_id
  const projectHomeHref = `/workspaces/${wsId}/projects/${pId}`
  const agentHref = `${projectHomeHref}/agent`
  const isEndpointProject = project.kind === "endpoint"
  const qc = useQueryClient()
  const [rotateNewKey, setRotateNewKey] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const [confirm, setConfirm] = useState<ConfirmKind | null>(null)
  const [revokeKeyTarget, setRevokeKeyTarget] = useState<ApiKeyRecord | null>(null)
  const [revokeLeasesOpen, setRevokeLeasesOpen] = useState(false)

  const requestedTab: TabKey = (VALID_TABS as readonly string[]).includes(tabParam ?? "") ? tabParam as TabKey : "overview"
  const setActiveTab = (key: TabKey) =>
    router.replace(agentTabHref(agentHref, requestedAgentId, key), { scroll: false })

  // Tools & MCP segment — URL-backed (`?view=`) so a KPI tile can link to it.
  const toolsView: ToolsView = (TOOLS_VIEWS as readonly string[]).includes(viewParam ?? "")
    ? viewParam as ToolsView
    : "declared"
  const overviewHref = (view?: ToolsView) => {
    const href = agentTabHref(agentHref, requestedAgentId, "overview")
    return view ? `${href}&view=${view}` : href
  }

  // ── Legacy tab redirects (UX-48) ──────────────────────────────────────────
  const legacyRedirect: string | null = (() => {
    if (!tabParam) return null
    if (tabParam === "reach") return `${overviewHref()}#locations`
    const page = LEGACY_TAB_PAGES[tabParam as keyof typeof LEGACY_TAB_PAGES]
    if (!page) return null
    const qs = id ? `?${new URLSearchParams({ agent: id }).toString()}` : ""
    return `${projectHomeHref}/${page}${qs}`
  })()
  useEffect(() => {
    if (legacyRedirect) router.replace(legacyRedirect)
  }, [legacyRedirect, router])

  const { data: agent, isLoading, error: agentError } = useQuery({
    queryKey: ["agents", wsId, pId, id],
    queryFn: () => api.agents.get(wsId, pId, id),
  })
  // D-2: on an endpoint project, list the project's agents so the declared
  // agent can point at the device agents that are actually enforced. Shares
  // the key the revisions page and audit shell use.
  const { data: projectAgentsData } = useQuery({
    queryKey: ["agents-names", "project", pId],
    queryFn: () => api.agents.list(wsId, pId, { limit: 200 }),
    enabled: isEndpointProject,
    staleTime: 5 * 60_000,
  })
  const agentRole = endpointAgentRole(project.kind, agent?.framework)
  const isDeclared = agentRole === "declared"
  const deviceAgents = (projectAgentsData?.agents ?? []).filter((a) => a.framework === "device")

  // Pull the agent's live identity schema so we can gate the Customers tab on
  // `scoping_dimension` presence. No live schema resolves to `null` ("hide the
  // tab") without a failing request: `fetchLiveAgentSchema` checks the schema
  // history first, so an agent without a schema logs no 404. retry: false
  // matches `useSchemaDimensions`' fail-CLOSED stance.
  const { data: schemaData, isLoading: schemaLoading } = useQuery({
    queryKey: ["schema", "dimensions", "agent", id || null],
    queryFn: () => fetchLiveAgentSchema(id),
    enabled: !!id,
    retry: false,
    staleTime: 5 * 60_000,
  })
  const scopingDimension: string | undefined =
    schemaData?.scoping_dimension ??
    schemaData?.definition?.scoping_dimension ??
    undefined
  // LOG-R3d — scoping dimension first, then any declared customer dims (deduped).
  const customerDimensions: string[] = useMemo(() => {
    if (!scopingDimension) return []
    const declared = schemaData?.definition?.dimensions ?? []
    const customerDims = declared
      .map((d) => d.name)
      .filter((name) => CUSTOMER_TIER_DIMENSIONS.includes(name))
    return Array.from(new Set([scopingDimension, ...customerDims]))
  }, [scopingDimension, schemaData])
  // Identity model — the `dashboards` thread toggle hides the Customers
  // surface when OFF. Shares the key with `identity-model-panel.tsx`.
  const { data: identityModelData, isLoading: identityModelLoading } = useQuery({
    queryKey: ["agents", id, "identity-model"],
    queryFn: () => api.agents.identityModel(id),
    enabled: !!id,
    staleTime: 30_000,
    retry: false,
  })
  const dashboardsThreadOn: boolean =
    identityModelData?.threads?.dashboards?.on ?? true
  // Customers tab RBAC gate — mirrors the backend `ProjectScopesRead` gate on
  // `GET /api/v1/agents/:id/scopes`.
  const { actions: effectiveActions, isError: effectiveActionsError } = useEffectiveActions({
    kind: "project",
    id: project.project_id,
  })
  const canReadScopes = effectiveActions?.has("ProjectScopesRead") ?? false
  const customersTabVisible =
    !!id &&
    !!scopingDimension &&
    (project.kind ?? "agent") === "agent" &&
    canReadScopes &&
    dashboardsThreadOn
  // Issue #27: `?tab=customers` while the Customers tab is hidden falls back
  // to Overview instead of a blank body. "Hidden" must be settled first (any
  // input that alone hides the tab has resolved), so an operator who CAN see
  // the tab doesn't get Overview flashed at them while the gates load.
  const actionsPending = effectiveActions === undefined && !effectiveActionsError
  const customersTabHiddenSettled =
    !customersTabVisible &&
    (!id ||
      (project.kind ?? "agent") !== "agent" ||
      (!schemaLoading && !scopingDimension) ||
      (!actionsPending && !canReadScopes) ||
      (!identityModelLoading && !dashboardsThreadOn))
  const activeTab: TabKey =
    requestedTab === "customers" && customersTabHiddenSettled ? "overview" : requestedTab

  // ── Overview KPIs ─────────────────────────────────────────────────────────
  // Each source shares its query key with the panel that renders the rows,
  // so TanStack dedups them and the tile and the panel always agree.
  const onOverview = activeTab === "overview"
  const observed = useObservedToolCalls(wsId, pId, id, { enabled: onOverview })
  const { data: grantedMcpData, isLoading: grantedLoading } = useQuery({
    queryKey: ["mcp", "agent-servers", wsId, pId, id],
    queryFn: () => api.mcp.servers.listAgentServers(wsId, pId, id),
    enabled: onOverview && !!id,
    staleTime: 30_000,
    retry: false,
  })
  const { data: mcpCandidatesData, isLoading: mcpCandidatesLoading } = useQuery({
    queryKey: mcpServerCandidatesQueryKey(wsId, pId, id),
    queryFn: () => api.agents.mcpServerCandidates(wsId, pId, id),
    enabled: onOverview && !!id,
    staleTime: 30_000,
    retry: false,
  })
  const mcpDriftCount = useMemo(
    () => groupMcpCandidatesByServer(mcpCandidatesData?.candidates ?? []).filter((s) => s.drift).length,
    [mcpCandidatesData],
  )
  const driftCount = observed.driftCount + mcpDriftCount

  // ── Credentials ───────────────────────────────────────────────────────────
  const { data: credentialsData, isLoading: credentialsLoading } = useQuery({
    queryKey: ["vault-leases", wsId, pId, id],
    queryFn: () => api.vault.leases(wsId, pId, { agent_id: id }),
    refetchInterval: 30_000,
    enabled: activeTab === "credentials",
  })
  const leases = credentialsData?.leases ?? []
  // Agent-scoped API keys for SDK onboarding, filtered client-side from the
  // tenant's key list (bounded to 500 keys per tenant).
  const { data: keysData, isLoading: keysLoading } = useQuery({
    queryKey: ["admin-api-keys"],
    queryFn: () => api.adminKeys.list(),
    enabled: activeTab === "credentials",
  })
  const agentScopedKeys: ApiKeyRecord[] = (keysData?.keys ?? []).filter(
    k => k.agent_scope === id && !k.revoked_at,
  )
  const [mintedKey, setMintedKey] = useState<string | null>(null)
  const [mintCopied, setMintCopied] = useState(false)
  const mintKeyForAgent = useMutation({
    mutationFn: () => api.adminKeys.create({
      email: agent?.owner_email ?? "",
      role: "operator",
      agent_scope: id,
      label: `agent:${agent?.name ?? id}`,
    }),
    onSuccess: (rec) => {
      setMintedKey(rec.plaintext_key)
      qc.invalidateQueries({ queryKey: ["admin-api-keys"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })
  // Confirmed mutations below surface their errors inside ConfirmActionDialog.
  const revokeKey = useMutation({
    mutationFn: (keyId: string) => api.adminKeys.revoke(keyId),
    onSuccess: () => {
      toast.success("Key revoked")
      qc.invalidateQueries({ queryKey: ["admin-api-keys"] })
    },
  })

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["agents", wsId, pId] })
    qc.invalidateQueries({ queryKey: ["agents-stats", wsId] })
  }

  const kill = useMutation({
    mutationFn: () => api.agents.kill(wsId, pId, id),
    onSuccess: () => { toast.success("Agent decommissioned — all tokens revoked"); invalidate(); router.push(projectHomeHref) },
  })
  const rotate = useMutation({
    mutationFn: () => api.agents.rotate(wsId, pId, id),
    onSuccess: (data) => {
      toast.success("Credentials rotated")
      if (data?.public_key_pem) setRotateNewKey(data.public_key_pem)
      invalidate()
    },
  })
  const activate = useMutation({
    mutationFn: () => api.agents.activate(wsId, pId, id),
    onSuccess: () => { toast.success("Agent activated"); invalidate() },
  })
  const suspend = useMutation({
    mutationFn: () => api.agents.suspend(wsId, pId, id),
    onSuccess: () => { toast.success("Agent suspended"); invalidate() },
  })
  const quarantine = useMutation({
    mutationFn: () => api.agents.quarantine(wsId, pId, id),
    onSuccess: () => { toast.success("Agent quarantined — all tokens revoked"); invalidate() },
  })
  const revokeAllLeases = useMutation({
    mutationFn: () => api.vault.revokeAgent(wsId, pId, id),
    onSuccess: (data) => {
      toast.success(`Revoked ${data.revoked} vault lease${data.revoked !== 1 ? "s" : ""}`)
      qc.invalidateQueries({ queryKey: ["vault-leases", wsId, pId, id] })
    },
  })

  // `?tab=reach` → scroll the Locations card into view once it is mounted.
  const agentLoaded = !!agent
  useEffect(() => {
    if (!agentLoaded || activeTab !== "overview") return
    if (typeof window === "undefined" || window.location.hash !== "#locations") return
    document.getElementById("locations")?.scrollIntoView({ block: "start" })
  }, [agentLoaded, activeTab])

  // A legacy tab URL is on its way to its new home; don't flash this page.
  if (legacyRedirect && tabParam !== "reach") return null

  if (isLoading) {
    return (
      <div className="space-y-6 pt-4" data-testid="agent-page-loading">
        <div className="pb-5 border-b border-border space-y-3">
          <div className="h-5 w-48 bg-muted rounded animate-pulse" />
          <div className="h-3 w-32 bg-muted rounded animate-pulse" />
        </div>
        {[...Array(4)].map((_, i) => (
          <div key={i} className="h-3 bg-muted rounded animate-pulse" style={{ width: `${60 + i * 10}%` }} />
        ))}
      </div>
    )
  }
  if (agentError) {
    const msg = (agentError as Error).message ?? ""
    const is404 = msg.includes("404") || msg.toLowerCase().includes("not found")
    return (
      <div className="py-20 text-center">
        <p className="text-body text-fg-secondary">{is404 ? "Agent not found" : "Failed to load agent"}</p>
      </div>
    )
  }
  if (!agent) return null

  const canActivate   = agent.status === "suspended" || agent.status === "quarantined"
  const canSuspend    = agent.status === "active"
  const canQuarantine = agent.status === "active" || agent.status === "suspended"
  const canKill       = agent.status === "active" || agent.status === "suspended" || agent.status === "quarantined"

  const fw = fwStyle(agent.framework)
  const status = agentStatus(agent.status)
  const displayName = humanizeIdentifier(agent.name) || agent.name
  const posture = postureTile(agent.governance_posture)

  // Actions menu — every lifecycle and credential action, gated by role.
  // The declared agent of an endpoint project has none (enforcement is per
  // device).
  const showRotate     = !isDeclared && isOperator
  const showMint       = !isDeclared && isAdmin
  const showSuspend    = !isDeclared && isOperator && canSuspend
  const showQuarantine = !isDeclared && isAdmin && canQuarantine
  const showKill       = !isDeclared && isAdmin && canKill
  const showActivate   = !isDeclared && isOperator && canActivate
  const hasRegularActions = showRotate || showMint
  const hasDangerActions = showSuspend || showQuarantine || showKill
  const hasActionsMenu = hasRegularActions || hasDangerActions

  const tabs: { key: TabKey; label: string }[] = [
    { key: "overview",     label: "Overview" },
    { key: "capabilities", label: "Capabilities" },
    // Only when the agent declares a scoping dimension and the operator can
    // read customer scopes (see `customersTabVisible`).
    ...(customersTabVisible ? [{ key: "customers" as const, label: "Customers" }] : []),
    { key: "credentials",  label: "Credentials" },
    { key: "schema",       label: "Identity schema" },
  ]

  const toolsViews: { key: ToolsView; label: string; count?: number }[] = [
    { key: "declared", label: "Declared" },
    { key: "granted",  label: "Granted" },
    { key: "observed", label: "Observed" },
    { key: "drift",    label: "Review drift", count: driftCount },
  ]

  const confirmCfg: Record<ConfirmKind, {
    title: string
    consequence: string[]
    confirmLabel: string
    tone: "danger" | "warning"
    run: () => Promise<unknown>
    pending: boolean
  }> = {
    activate: {
      title: `Activate ${displayName}?`,
      consequence: [
        "The agent returns to active and can get new tokens.",
        ...(agent.status === "quarantined" ? ["Make sure the incident is resolved before reactivating."] : []),
      ],
      confirmLabel: "Activate agent",
      tone: "warning",
      run: () => activate.mutateAsync(),
      pending: activate.isPending,
    },
    suspend: {
      title: `Suspend ${displayName}?`,
      consequence: [
        "Every active token for this agent is revoked and its activity pauses.",
        "The SDK needs a new token to resume. You can activate the agent again later.",
      ],
      confirmLabel: "Suspend agent",
      tone: "warning",
      run: () => suspend.mutateAsync(),
      pending: suspend.isPending,
    },
    quarantine: {
      title: `Quarantine ${displayName}?`,
      consequence: [
        "Every active token is revoked and all new requests are blocked.",
        "You can reverse this once the incident is resolved.",
      ],
      confirmLabel: "Quarantine agent",
      tone: "danger",
      run: () => quarantine.mutateAsync(),
      pending: quarantine.isPending,
    },
    kill: {
      title: `Kill ${displayName}?`,
      consequence: [
        "Every active token is revoked and the agent is permanently decommissioned.",
        "This can't be undone: a decommissioned agent can't be reactivated.",
      ],
      confirmLabel: "Kill agent",
      tone: "danger",
      run: () => kill.mutateAsync(),
      pending: kill.isPending,
    },
    rotate: {
      title: `Rotate credentials for ${displayName}?`,
      consequence: [
        "The agent gets a new signing keypair. Tokens signed with the old key stop working.",
        "The new public key is shown once, so you can update any external verifier.",
      ],
      confirmLabel: "Rotate credentials",
      tone: "warning",
      run: () => rotate.mutateAsync(),
      pending: rotate.isPending,
    },
  }
  const activeConfirm = confirm ? confirmCfg[confirm] : null

  const deepLinkQs = new URLSearchParams({ agent: id }).toString()
  // Sessions and End users are customer-scoped views. An endpoint project's
  // declared agent carries no end-user traffic of its own (devices do), so
  // those links only show for it when its live schema declares a scoping
  // dimension, i.e. it actually has customer-scoped data.
  const showCustomerLinks = !isDeclared || !!scopingDimension
  const deepLinks = [
    { href: `${projectHomeHref}/audit?${deepLinkQs}`,    label: "View activity", testId: "agent-link-activity" },
    ...(showCustomerLinks
      ? [
          { href: `${projectHomeHref}/sessions?${deepLinkQs}`, label: "Sessions",  testId: "agent-link-sessions" },
          { href: `${projectHomeHref}/users?${deepLinkQs}`,    label: "End users", testId: "agent-link-users" },
        ]
      : []),
  ]

  return (
    <div className="flex flex-col gap-4 min-h-full">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 animate-fade-in-up stagger-1">
        <button
          onClick={() => router.back()}
          className="text-fg-secondary hover:text-foreground transition-colors text-body leading-none"
          aria-label="Go back"
        >{"←"}</button>
        <Link href={projectHomeHref} className="text-body text-fg-secondary hover:text-foreground transition-colors">
          Project home
        </Link>
        <span className="text-fg-tertiary text-body">/</span>
        <span className="text-body text-fg-secondary truncate max-w-[240px]">{displayName}</span>
      </div>

      <div className="flex flex-1 min-h-0 gap-8 animate-fade-in-up stagger-2">

        {/* ── Sidebar ───────────────────────────────────────────────────── */}
        <aside className="w-[232px] shrink-0 border-r border-border pr-6" data-testid="agent-sidebar">
          <div className="space-y-5 sticky top-4">

            <StatusBadge
              intent={status.intent}
              label={status.label}
              variant="solid"
              size="md"
              testId="agent-status-badge"
              data-status={agent.status}
            />

            <div>
              <h1
                className={cn(
                  "text-subhead font-semibold tracking-tight break-words leading-snug",
                  agent.status === "decommissioned" ? "text-fg-secondary line-through" : "text-foreground",
                )}
                title={agent.name}
              >
                {displayName}
              </h1>
              <div className="flex items-center gap-1.5 mt-2 flex-wrap">
                <span className={cn("inline-flex items-center gap-1.5 px-1.5 py-0.5 text-meta font-medium rounded-md", fw.bg, fw.text)}>
                  <BrandIcon name={agent.framework} size={11} className="shrink-0" />
                  {agent.framework}
                </span>
                <span className="text-meta text-fg-secondary">
                  {sentenceCase(agent.trust_level)} trust
                </span>
                <span className="text-meta text-fg-secondary tabular-nums">v{agent.version}</span>
              </div>
              {/* HITL capability badge (HITL-10) — honest, addon-driven. */}
              {!isDeclared && (
                <div className="mt-2">
                  <HitlCapabilityBadge effectiveAddons={effectiveAddons} />
                </div>
              )}
            </div>

            {/* Edit + Actions menu. Destructive actions only live in the menu. */}
            <div className="space-y-1.5" data-testid="agent-sidebar-actions">
              <PermissionGate minRole="admin">
                {/* EditAgentSheet owns its trigger; lift it to normal contrast. */}
                <div className="rounded-md border border-border [&_button]:text-foreground [&_button]:font-medium" data-testid="agent-edit">
                  <EditAgentSheet agent={agent} wsId={wsId} pId={pId} />
                </div>
              </PermissionGate>

              {showActivate && (
                <Button
                  variant="outline"
                  className="w-full justify-start"
                  onClick={() => setConfirm("activate")}
                  data-testid="agent-action-activate"
                >
                  <PlayCircle aria-hidden /> Activate agent
                </Button>
              )}

              {hasActionsMenu && (
                <DropdownMenu>
                  <DropdownMenuTrigger
                    render={
                      <Button
                        variant="outline"
                        className="w-full justify-between"
                        data-testid="agent-actions-menu"
                      />
                    }
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <MoreHorizontal aria-hidden /> Actions
                    </span>
                    <ChevronDown aria-hidden className="text-fg-tertiary" />
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="start" className="w-auto min-w-52">
                    {showRotate && (
                      <DropdownMenuItem
                        onClick={() => setConfirm("rotate")}
                        disabled={rotate.isPending}
                        data-testid="agent-action-rotate"
                      >
                        <RefreshCw aria-hidden /> Rotate credentials
                      </DropdownMenuItem>
                    )}
                    {showMint && (
                      <DropdownMenuItem
                        onClick={() => mintKeyForAgent.mutate()}
                        disabled={mintKeyForAgent.isPending || !agent.owner_email}
                        data-testid="agent-action-mint-key"
                      >
                        <KeyRound aria-hidden /> {mintKeyForAgent.isPending ? "Minting…" : "Mint API key"}
                      </DropdownMenuItem>
                    )}
                    {hasRegularActions && hasDangerActions && <DropdownMenuSeparator />}
                    {showSuspend && (
                      <DropdownMenuItem
                        variant="destructive"
                        onClick={() => setConfirm("suspend")}
                        data-testid="agent-action-suspend"
                      >
                        <PauseCircle aria-hidden /> Suspend agent
                      </DropdownMenuItem>
                    )}
                    {showQuarantine && (
                      <DropdownMenuItem
                        variant="destructive"
                        onClick={() => setConfirm("quarantine")}
                        data-testid="agent-action-quarantine"
                      >
                        <Siren aria-hidden /> Quarantine agent
                      </DropdownMenuItem>
                    )}
                    {showKill && (
                      <DropdownMenuItem
                        variant="destructive"
                        onClick={() => setConfirm("kill")}
                        data-testid="agent-action-kill"
                      >
                        <Zap aria-hidden /> Emergency kill
                      </DropdownMenuItem>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              )}
            </div>

            <div className="pt-4 border-t border-border">
              <h2 className="text-meta font-semibold text-foreground mb-3">Details</h2>
              <KeyValueList
                layout="stacked"
                testId="agent-details"
                items={[
                  {
                    label: "Agent ID",
                    value: agent.agent_id,
                    mono: true,
                    copy: true,
                    testId: "agent-detail-id",
                  },
                  { label: "Owner", value: agent.owner_email, testId: "agent-detail-owner" },
                  {
                    label: "Created",
                    value: <span title={fmtDateTime(agent.created_at)}>{fmtRelative(agent.created_at)}</span>,
                    testId: "agent-detail-created",
                  },
                  {
                    label: "Last active",
                    value: agent.last_active
                      ? <span title={fmtDateTime(agent.last_active)}>{fmtRelative(agent.last_active)}</span>
                      : null,
                    empty: "Never",
                    testId: "agent-detail-last-active",
                  },
                ]}
              />
            </div>
          </div>
        </aside>

        {/* ── Tabs + content ────────────────────────────────────────────── */}
        <div className="flex-1 min-w-0">

          <div role="tablist" aria-label="Agent sections" className="flex gap-6 border-b border-border mb-5" data-testid="agent-tabs">
            {tabs.map(tab => (
              <button
                key={tab.key}
                role="tab"
                aria-selected={activeTab === tab.key}
                data-testid={`agent-tab-${tab.key}`}
                onClick={() => setActiveTab(tab.key)}
                className={cn(
                  "py-2 -mb-px text-body font-medium border-b-2 transition-colors",
                  activeTab === tab.key
                    ? "border-foreground text-foreground"
                    : "border-transparent text-fg-secondary hover:text-foreground hover:border-border",
                )}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* ── Overview ──────────────────────────────────────────────────── */}
          {activeTab === "overview" && <div className="space-y-4" data-testid="agent-overview">

            {/* Deep links to the project pages that hold this agent's traffic. */}
            <nav aria-label="This agent elsewhere" className="flex flex-wrap items-center gap-2" data-testid="agent-deep-links">
              {deepLinks.map(l => (
                <Link
                  key={l.testId}
                  href={l.href}
                  data-testid={l.testId}
                  className="inline-flex items-center gap-1 rounded-full border border-border bg-card px-3 py-1 text-meta font-medium text-foreground hover:bg-muted transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {l.label} <ArrowRight aria-hidden className="size-3.5" />
                </Link>
              ))}
            </nav>

            {isDeclared && (
              // D-2: the declared agent of an endpoint project is not the
              // enforced principal — say so once, link the device agents
              // that are, and offer the way there.
              <SectionCard
                testId="endpoint-declared-agent-notice"
                icon={ENTITY_ICONS.device}
                title="Declared agent"
                description="This is the project's declared agent. Enforcement happens on devices."
                info="On an endpoint project, Lupid enforces each enrolled device's own agent. That agent holds the policy, posture and revisions; this one only describes the project."
                actions={
                  <Button nativeButton={false} render={<Link href={`${projectHomeHref}/devices`} />} data-testid="agent-go-to-devices">
                    Go to devices <ArrowRight aria-hidden />
                  </Button>
                }
              >
                {deviceAgents.length > 0 ? (
                  <div className="space-y-1.5">
                    <p className="text-meta text-fg-secondary">Device agents</p>
                    <ul className="flex flex-wrap gap-x-4 gap-y-1">
                      {deviceAgents.map((a) => (
                        <li key={a.agent_id}>
                          <Link
                            href={agentPageHref(agentHref, a.agent_id)}
                            className="text-body font-medium text-primary underline-offset-2 hover:underline"
                            data-testid={`endpoint-device-agent-link-${a.agent_id}`}
                          >
                            {humanizeIdentifier(a.name)}
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <p className="text-body text-fg-secondary">
                    No device is enrolled yet. Enroll a device to get a device agent.
                  </p>
                )}
              </SectionCard>
            )}

            {/* Signal first (Principle 1). */}
            <StatGrid testId="agent-kpis">
              <StatTile
                label="Tools observed"
                value={observed.error ? null : observed.count}
                icon={Wrench}
                intent="neutral"
                loading={observed.isLoading}
                caption="Last 30 days"
                href={`${overviewHref("observed")}#tools-mcp`}
                testId="agent-kpi-tools-observed"
              />
              <StatTile
                label="MCP granted"
                value={grantedMcpData ? grantedMcpData.servers.length : null}
                icon={ENTITY_ICONS.mcp_server}
                intent="neutral"
                loading={grantedLoading && !!id}
                caption="Servers this agent may call"
                href={`${overviewHref("granted")}#tools-mcp`}
                testId="agent-kpi-mcp-granted"
              />
              <StatTile
                label="Drift to review"
                value={driftCount}
                icon={ENTITY_ICONS.shadow}
                positiveIntent="warn"
                loading={observed.isLoading || (mcpCandidatesLoading && !!id)}
                caption={driftCount > 0 ? "Used but not declared or granted" : "Nothing to review"}
                href={`${overviewHref("drift")}#tools-mcp`}
                testId="agent-kpi-drift"
              />
              {isDeclared ? (
                <StatTile
                  label="Posture"
                  value="On devices"
                  icon={ENTITY_ICONS.posture}
                  intent="neutral"
                  caption="Each device agent has its own"
                  testId="agent-kpi-posture"
                />
              ) : (
                <StatTile
                  label="Posture"
                  value={posture.value}
                  icon={ENTITY_ICONS.posture}
                  intent={posture.intent}
                  caption={posture.caption}
                  href={`${overviewHref(toolsView)}#posture`}
                  testId="agent-kpi-posture"
                />
              )}
            </StatGrid>

            {/* Notices that apply. */}
            {/* D-2: a device agent is the enforced principal; say so. */}
            {agentRole === "device" && (
              <EndpointAgentNotice role="device" agentHref={agentHref} deviceAgents={deviceAgents} />
            )}

            {/* Web-agent notices; an endpoint project has no proxy or engine
                sidecar for this principal. */}
            {!isEndpointProject && (
              <InterceptionHealthPanel wsId={wsId} pId={pId} agentId={id} />
            )}
            {!isEndpointProject && <EngineHealthPanel agentId={id} />}

            {/* F-9 — no Cedar policy ⇒ silent deny-all. Renders nothing once a
                policy exists. */}
            {!isDeclared && (
              <AgentNoPolicyBanner wsId={wsId} pId={pId} agentId={id} />
            )}

            {/* One card for the agent's tool and MCP surface. Each view is an
                existing panel; their own card chrome is flattened so they
                read as sections of this card. */}
            <div id="tools-mcp" className="scroll-mt-20">
              <SectionCard
                testId="agent-tools-mcp"
                icon={Wrench}
                title="Tools & MCP"
                info="Declared is what the agent says it uses. Granted is what operators allowed. Observed is what it actually called in the last 30 days. Review drift lists tools and MCP servers it used without being declared or granted."
              >
                <div
                  role="group"
                  aria-label="Tools and MCP view"
                  className="inline-flex flex-wrap gap-1 rounded-lg border border-border bg-surface-2 p-1"
                  data-testid="agent-tools-mcp-views"
                >
                  {toolsViews.map(v => {
                    const selected = toolsView === v.key
                    return (
                      <button
                        key={v.key}
                        type="button"
                        aria-pressed={selected}
                        data-testid={`agent-tools-view-${v.key}`}
                        onClick={() => router.replace(overviewHref(v.key), { scroll: false })}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-md px-3 py-1 text-body font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                          selected
                            ? "bg-card text-foreground shadow-xs"
                            : "text-fg-secondary hover:text-foreground",
                        )}
                      >
                        {v.label}
                        {v.count != null && v.count > 0 && (
                          <span
                            className="rounded-full bg-status-warn-bg px-1.5 text-meta tabular-nums text-status-warn-fg"
                            data-testid="agent-tools-drift-count"
                          >
                            {v.count}
                          </span>
                        )}
                      </button>
                    )
                  })}
                </div>

                <div
                  className={cn(
                    "mt-4 space-y-5",
                    // Flatten the nested panels' card chrome.
                    "[&_[data-slot=card]]:rounded-none [&_[data-slot=card]]:border-0 [&_[data-slot=card]]:bg-transparent [&_[data-slot=card]]:py-0 [&_[data-slot=card]]:shadow-none",
                    "[&_[data-slot=card-header]]:px-0 [&_[data-slot=card-content]]:px-0 [&_[data-slot=card-footer]]:px-0",
                    "[&_[data-slot=card]]:gap-2 [&_[data-slot=card-title]]:text-body",
                  )}
                  data-testid={`agent-tools-view-panel-${toolsView}`}
                >
                  {toolsView === "declared" && (
                    <>
                      {/* Declared capabilities, MCP servers and tools from the
                          manifest (hides itself when all are empty). */}
                      <AgentCapabilitiesPanel
                        capabilities={agent.capabilities}
                        mcpServers={agent.mcp_servers}
                        declaredTools={agent.declared_tools}
                      />
                      {/* MCP-SEE-2 — declared MCP servers reconciled against grants. */}
                      <DeclaredReachPanel agentId={id} />
                    </>
                  )}
                  {toolsView === "granted" && (
                    <GrantedMcpPanel wsId={wsId} pId={pId} agentId={id} enabled={onOverview} />
                  )}
                  {toolsView === "observed" && (
                    <ObservedToolsPanel wsId={wsId} pId={pId} agentId={id} enabled={onOverview} />
                  )}
                  {toolsView === "drift" && (
                    <>
                      {/* Observe → declare: promote drift tools into
                          `declared_tools` (applied live or queued for review). */}
                      <PromoteCandidatesPanel wsId={wsId} pId={pId} agentId={id} enabled={onOverview} />
                      {/* The MCP twin: grant drift MCP servers. */}
                      <McpPromotePanel wsId={wsId} pId={pId} agentId={id} enabled={onOverview} />
                    </>
                  )}
                </div>
              </SectionCard>
            </div>

            {/* Per-agent governance posture (observe ⇄ enforce ⇄ inherit). */}
            {!isDeclared && (
              <div id="posture" className="scroll-mt-20 space-y-2">
                <GovernancePostureCard
                  wsId={wsId}
                  pId={pId}
                  agentId={id}
                  posture={agent.governance_posture}
                />
              </div>
            )}
            {/* Agent-level DLP default, as a labelled row in its own section.
                The control is admin-only (it renders nothing otherwise), so
                the section only shows for admins. */}
            {id && isAdmin && (
              <SectionCard
                testId="agent-data-protection"
                icon={ShieldAlert}
                title="Data protection"
                info="The agent's DLP default sets what happens when a prompt or tool call contains personal data (email, phone, SSN, credit card, IP address). Per-customer settings can only tighten it. Credentials are always blocked."
              >
                <div
                  className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2"
                  data-testid="agent-dlp-row"
                >
                  <div className="min-w-0">
                    <p className="text-body font-medium text-foreground">Agent DLP</p>
                    <p className="text-meta text-fg-secondary">
                      Default PII actions for every customer of this agent.
                    </p>
                  </div>
                  <DlpConfigControl agentId={id} isAdmin={isAdmin} />
                </div>
              </SectionCard>
            )}

            {agent.purpose && (
              <SectionCard testId="agent-purpose" icon={FileText} title="Purpose">
                <p className="text-body text-fg-secondary leading-relaxed">{agent.purpose}</p>
              </SectionCard>
            )}

            {agent.data_classes.length > 0 && (
              <SectionCard
                testId="agent-data-classes"
                icon={Database}
                title="Data classes"
                meta={<span className="tabular-nums">{agent.data_classes.length}</span>}
              >
                <div className="flex flex-wrap gap-1.5">
                  {agent.data_classes.map(d => (
                    <Badge key={d} variant="outline">{d}</Badge>
                  ))}
                </div>
              </SectionCard>
            )}

            {/* Locations (formerly the Reach tab). The panel owns its query
                and its "Locations" card. */}
            <div id="locations" className="scroll-mt-20" data-testid="agent-locations">
              <AgentReachPanel wsId={wsId} pId={pId} agentId={id} />
            </div>
          </div>}

          {/* ── Capabilities ─────────────────────────────────────────────── */}
          {activeTab === "capabilities" && (
            <CapabilityManager showHeading={false} />
          )}

          {/* ── Customers ────────────────────────────────────────────────── */}
          {activeTab === "customers" && customersTabVisible && scopingDimension && (
            <CustomersTab
              agentId={id}
              scopingDimension={scopingDimension}
              customerDimensions={customerDimensions}
              workspaceId={wsId}
              projectId={pId}
              tenantId={project.tenant_id}
              label={identityModelData?.label}
              labelPlural={identityModelData?.label_plural}
            />
          )}

          {/* ── Credentials ──────────────────────────────────────────────── */}
          {activeTab === "credentials" && <div className="space-y-4" data-testid="agent-credentials">

            {isDeclared && (
              <p className="text-body text-fg-secondary" data-testid="agent-credentials-declared-note">
                This is the project&apos;s declared agent. Keys and leases for enforcement belong to each device agent.
              </p>
            )}

            <SectionCard
              testId="agent-api-keys"
              icon={ENTITY_ICONS.api_key}
              title="SDK API keys"
              meta={!keysLoading ? <span className="tabular-nums">{agentScopedKeys.length}</span> : undefined}
              description={<>Long-lived keys scoped to this agent. Use one as <code className="font-mono">apiKey</code> in the Lupid SDK config.</>}
              actions={
                <>
                  <Link
                    href={`${projectHomeHref}/api-keys`}
                    className="inline-flex items-center gap-1 text-body font-medium text-primary underline-offset-2 hover:underline"
                    data-testid="agent-manage-project-keys"
                  >
                    Manage all project keys <ArrowRight aria-hidden className="size-3.5" />
                  </Link>
                  {showMint && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => mintKeyForAgent.mutate()}
                      disabled={mintKeyForAgent.isPending || !agent.owner_email}
                      data-testid="agent-mint-key"
                    >
                      <KeyRound aria-hidden />
                      {mintKeyForAgent.isPending ? "Minting…" : "Mint API key"}
                    </Button>
                  )}
                </>
              }
            >
              {keysLoading ? (
                <div className="text-body text-fg-secondary">Loading{"…"}</div>
              ) : agentScopedKeys.length === 0 ? (
                <p className="text-body text-fg-secondary" data-testid="agent-api-keys-empty">
                  No API keys scoped to this agent yet.
                  {showMint && " Mint one to connect the agent through the Lupid SDK."}
                </p>
              ) : (
                <ul className="divide-y divide-border rounded-md border border-border" data-testid="agent-api-keys-list">
                  {agentScopedKeys.map(k => (
                    <li key={k.id} className="px-4 py-3 flex items-center justify-between gap-4" data-testid={`agent-api-key-${k.id}`}>
                      <div className="min-w-0 flex-1">
                        <p className="text-body font-medium text-foreground truncate" title={apiKeyLabel(k)}>
                          {apiKeyLabel(k)}
                        </p>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-meta text-fg-secondary">
                          <span>{humanizeRole(k.role)}</span>
                          <span aria-hidden>·</span>
                          <span title={fmtDateTime(k.created_at)}>Created {fmtRelative(k.created_at)}</span>
                          <span aria-hidden>·</span>
                          <span>Last used {k.last_used_at ? fmtRelative(k.last_used_at) : "never"}</span>
                          <span aria-hidden>·</span>
                          <span className="inline-flex items-center">
                            <code className="font-mono text-fg-tertiary" title={k.id}>{k.id.slice(0, 8)}</code>
                            <CopyValueButton value={k.id} label="Copy key ID" className="-my-1" />
                          </span>
                        </div>
                      </div>
                      {!isDeclared && (
                        <PermissionGate minRole="admin">
                          <DropdownMenu>
                            <DropdownMenuTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  aria-label={`Actions for ${apiKeyLabel(k)}`}
                                  data-testid={`agent-api-key-menu-${k.id}`}
                                />
                              }
                            >
                              <MoreHorizontal aria-hidden />
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-auto min-w-36">
                              <DropdownMenuItem
                                variant="destructive"
                                onClick={() => setRevokeKeyTarget(k)}
                                data-testid={`agent-api-key-revoke-${k.id}`}
                              >
                                Revoke key
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </PermissionGate>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </SectionCard>

            <SectionCard
              testId="agent-vault-leases"
              icon={ENTITY_ICONS.vault}
              title="Vault leases"
              meta={!credentialsLoading ? <span className="tabular-nums">{leases.length}</span> : undefined}
              description="Short-lived credentials the vault issued to this agent."
              actions={
                !isDeclared ? (
                  <PermissionGate minRole="admin">
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        render={
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label="Vault lease actions"
                            data-testid="agent-vault-leases-menu"
                          />
                        }
                      >
                        <MoreHorizontal aria-hidden />
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-auto min-w-44">
                        <DropdownMenuItem
                          variant="destructive"
                          disabled={leases.length === 0}
                          onClick={() => setRevokeLeasesOpen(true)}
                          data-testid="agent-vault-revoke-all"
                        >
                          <KeyRound aria-hidden /> Revoke all leases
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </PermissionGate>
                ) : undefined
              }
            >
              {!credentialsLoading && leases.length === 0 ? (
                <p className="text-body text-fg-secondary" data-testid="agent-vault-leases-empty">
                  No active vault leases
                </p>
              ) : (
                <DataTable columns={credentialColumns} data={leases} isLoading={credentialsLoading} />
              )}
            </SectionCard>
          </div>}

          {/* ── Identity schema ──────────────────────────────────────────── */}
          {activeTab === "schema" && (
            <AgentSchemaPanel
              agentId={id}
              workspaceId={wsId}
              projectId={pId}
            />
          )}

        </div>
      </div>

      {/* Lifecycle / rotate confirmation (UX-13). */}
      {activeConfirm && (
        <ConfirmActionDialog
          open={!!confirm}
          onOpenChange={(o) => { if (!o) setConfirm(null) }}
          title={activeConfirm.title}
          consequence={activeConfirm.consequence}
          confirmLabel={activeConfirm.confirmLabel}
          tone={activeConfirm.tone}
          applies="now"
          pending={activeConfirm.pending}
          onConfirm={() => activeConfirm.run()}
          testId={`agent-confirm-${confirm}`}
        />
      )}

      <ConfirmActionDialog
        open={!!revokeKeyTarget}
        onOpenChange={(o) => { if (!o) setRevokeKeyTarget(null) }}
        title="Revoke this API key?"
        consequence={[
          `Any SDK using "${revokeKeyTarget ? apiKeyLabel(revokeKeyTarget) : ""}" starts failing immediately.`,
          "Mint a replacement first if the agent must keep running.",
        ]}
        confirmLabel="Revoke key"
        tone="danger"
        applies="now"
        pending={revokeKey.isPending}
        onConfirm={async () => { if (revokeKeyTarget) await revokeKey.mutateAsync(revokeKeyTarget.id) }}
        testId="agent-confirm-revoke-key"
      />

      <ConfirmActionDialog
        open={revokeLeasesOpen}
        onOpenChange={setRevokeLeasesOpen}
        title={`Revoke all vault leases for ${displayName}?`}
        consequence={[
          "Every active credential lease is invalidated. In-flight API calls will fail.",
          "This can't be undone.",
        ]}
        confirmLabel="Revoke all leases"
        tone="danger"
        applies="now"
        pending={revokeAllLeases.isPending}
        onConfirm={() => revokeAllLeases.mutateAsync()}
        testId="agent-confirm-revoke-leases"
      />

      {/* API key plaintext reveal — shown once after mint */}
      <Dialog open={!!mintedKey} onOpenChange={(o) => { if (!o) { setMintedKey(null); setMintCopied(false) } }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>API key minted. Copy it now</DialogTitle>
          </DialogHeader>
          <p className="text-body text-fg-secondary">
            This is the only time the key is shown. Use it as <code className="font-mono">apiKey</code> in the Lupid SDK.
          </p>
          <pre className="text-meta font-mono bg-muted rounded-md p-3 overflow-x-auto break-all whitespace-pre-wrap select-all" data-testid="agent-minted-key">
            {mintedKey}
          </pre>
          <Button
            variant="outline"
            className="mt-1 w-fit"
            onClick={() => {
              navigator.clipboard.writeText(mintedKey ?? "")
              setMintCopied(true)
              setTimeout(() => setMintCopied(false), 2000)
            }}
          >
            {mintCopied
              ? <><Check aria-hidden className="text-status-ok-fg" />Copied</>
              : <><Copy aria-hidden />Copy key</>}
          </Button>
        </DialogContent>
      </Dialog>

      {/* Rotate key reveal dialog */}
      <Dialog open={!!rotateNewKey} onOpenChange={() => setRotateNewKey(null)}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>New public key</DialogTitle>
          </DialogHeader>
          <p className="text-body text-fg-secondary">
            The agent&apos;s signing keypair was rotated. Copy the new public key if an external service verifies this agent&apos;s tokens.
          </p>
          <pre className="text-meta font-mono bg-muted rounded-md p-3 overflow-x-auto break-all whitespace-pre-wrap" data-testid="agent-rotated-key">
            {rotateNewKey}
          </pre>
          <Button
            variant="outline"
            className="mt-1 w-fit"
            onClick={() => {
              navigator.clipboard.writeText(rotateNewKey ?? "")
              setCopied(true)
              setTimeout(() => setCopied(false), 2000)
            }}
          >
            {copied
              ? <><Check aria-hidden className="text-status-ok-fg" />Copied</>
              : <><Copy aria-hidden />Copy key</>}
          </Button>
        </DialogContent>
      </Dialog>
    </div>
  )
}
