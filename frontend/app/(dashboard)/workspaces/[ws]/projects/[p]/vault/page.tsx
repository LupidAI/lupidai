"use client"

import { useState, useEffect, useCallback, useMemo } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { RefreshCw, KeyRound, Ticket, Braces } from "lucide-react"
import { api } from "@/lib/api"
import type { LeaseRecord, CredentialRecord, ProjectKind } from "@/lib/types"
import { PROJECT_NAV } from "@/lib/nav/config"
import type { NavItem } from "@/lib/nav/types"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/empty-state"
import { PermissionGate } from "@/components/permission-gate"
import { VaultHealthStrip } from "@/components/vault/vault-health-strip"
import { CredentialRail } from "@/components/vault/credential-rail"
import { LeaseFeed } from "@/components/vault/lease-feed"
import { StoreCredentialPanel } from "@/components/vault/store-credential-panel"
import { IssueLeasePanel, type IssueLeaseData } from "@/components/vault/issue-lease-panel"
import { isNonExpiringLease } from "@/components/vault/lease-utils"
import { useProjectContext } from "@/contexts/project-context"

// ── Issued Credential Banner ────────────────────────────────────────────────
// Shows the live credential value immediately after a lease is issued.
// Follows HashiCorp Vault / AWS Secrets Manager UX pattern:
// display once, copyable, with "not shown again" warning.

function IssuedCredentialBanner({
  data,
  onDismiss,
}: {
  data: IssueLeaseData
  onDismiss: () => void
}) {
  const [revealed, setRevealed] = useState(false)
  const [copied, setCopied] = useState(false)
  const [uriCopied, setUriCopied] = useState(false)

  // PASS2-FE-02 Item 8 — the SDK resolves this placeholder scheme to the live
  // secret at runtime (see `sdk/typescript/src/instrumentation/fetch-interceptor.ts`),
  // so the operator can hand the agent the stable reference instead of the raw
  // secret value. The lease can rotate underneath the same URI.
  const placeholderUri = `agentum://SECRET/${data.lease_id}`

  function copyText(text: string, mark: (v: boolean) => void) {
    const doLegacy = () => {
      try {
        const el = document.createElement("textarea")
        el.value = text
        el.style.cssText = "position:fixed;top:-9999px;opacity:0"
        document.body.appendChild(el)
        el.select()
        document.execCommand("copy")
        document.body.removeChild(el)
      } catch { /* silent */ }
    }
    if (navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(doLegacy)
    } else {
      doLegacy()
    }
    mark(true)
    setTimeout(() => mark(false), 2000)
  }

  function handleCopy() {
    copyText(data.value, setCopied)
  }

  return (
    <div
      data-testid="issued-credential-banner"
      className="mx-6 mb-4 rounded-xl border border-teal-400/30 shadow-lg"
      style={{ background: "hsl(166 60% 45% / 0.05)" }}
    >
      {/* Header */}
      <div className="flex items-center justify-between px-5 py-3 border-b border-teal-400/20">
        <div className="flex items-center gap-2">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="hsl(166, 60%, 45%)" strokeWidth="2" aria-hidden="true">
            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
            <polyline points="22 4 12 14.01 9 11.01" />
          </svg>
          <span className="text-body font-semibold text-teal-400">
            Lease issued — <span className="font-mono">{data.service_name}</span>
          </span>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          className="p-1 rounded hover:bg-teal-400/10 text-teal-400/60 hover:text-teal-400 transition-colors"
          aria-label="Dismiss"
        >
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </div>

      {/* Body */}
      <div className="px-5 py-4 space-y-3">
        {/* Warning */}
        <p className="flex items-center gap-1.5 text-body text-amber-400/90">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          Copy this value now — it will not be shown again after you dismiss this banner
        </p>

        {/* Value field */}
        <div className="flex items-center gap-2">
          <div className="flex-1 font-mono text-xs bg-black/30 rounded-md px-3 py-2 border border-border text-fg-secondary overflow-hidden">
            {revealed ? (
              <span className="break-all">{data.value}</span>
            ) : (
              <span className="tracking-mono opacity-60">{"•".repeat(Math.min(data.value.length, 40))}</span>
            )}
          </div>
          <button
            type="button"
            onClick={() => setRevealed((v) => !v)}
            className="shrink-0 px-2.5 py-2 text-body rounded-md border border-border text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors whitespace-nowrap"
          >
            {revealed ? "Hide" : "Reveal"}
          </button>
          <button
            type="button"
            onClick={handleCopy}
            className={`shrink-0 px-3 py-2 text-body font-medium rounded-md border transition-colors whitespace-nowrap ${
              copied
                ? "border-teal-400/60 bg-teal-400/10 text-teal-400"
                : "border-border text-muted-foreground hover:text-foreground hover:bg-muted/40"
            }`}
          >
            {copied ? "Copied!" : "Copy"}
          </button>
        </div>

        {/* PASS2-FE-02 Item 8 — SDK placeholder URI. Hand this stable reference
            to the agent instead of the raw secret; the Agentum SDK resolves
            `agentum://SECRET/<lease_id>` to the live secret at request time. */}
        <div className="space-y-1.5">
          <span
            className="text-body text-fg-secondary"
            title="The Agentum SDK resolves this scheme to the live secret at runtime. Use it in place of the raw value so the lease can rotate without changing agent config."
          >
            SDK reference URI
          </span>
          <div className="flex items-center gap-2">
            <code
              data-testid="issued-credential-uri"
              className="flex-1 font-mono text-xs bg-black/30 rounded-md px-3 py-2 border border-border text-fg-secondary overflow-hidden break-all"
            >
              {placeholderUri}
            </code>
            <button
              type="button"
              data-testid="copy-credential-uri-btn"
              onClick={() => copyText(placeholderUri, setUriCopied)}
              className={`shrink-0 px-3 py-2 text-body font-medium rounded-md border transition-colors whitespace-nowrap ${
                uriCopied
                  ? "border-teal-400/60 bg-teal-400/10 text-teal-400"
                  : "border-border text-muted-foreground hover:text-foreground hover:bg-muted/40"
              }`}
            >
              {uriCopied ? "Copied!" : "Copy URI"}
            </button>
          </div>
        </div>

        {/* Meta */}
        <div className="flex items-center justify-between text-body text-fg-tertiary">
          <span>
            Lease ID: <span className="font-mono">{data.lease_id.slice(0, 8)}…</span>
          </span>
          <span>
            {data.non_expiring || isNonExpiringLease(data.expires_at)
              ? "Never expires — revoke to stop"
              : `Expires ${new Date(data.expires_at).toLocaleString()}`}
          </span>
        </div>
      </div>
    </div>
  )
}

// ── Kind guard (UX-47 / W4-T6) ──────────────────────────────────────────────
// Vault is an SDK-agent concept; endpoint projects use device certificates.
// The allowed kinds come from the SAME nav config entry that hides the
// sidebar item, so the sidebar and the page can never disagree.

/** `allowedKinds` of the project-nav item with this id (children included). */
function navAllowedKinds(id: string): ReadonlyArray<ProjectKind> | undefined {
  const walk = (items: ReadonlyArray<NavItem>): NavItem | undefined => {
    for (const it of items) {
      if (it.id === id) return it
      const hit = it.children ? walk(it.children) : undefined
      if (hit) return hit
    }
    return undefined
  }
  for (const section of PROJECT_NAV) {
    const hit = walk(section.items)
    if (hit) return hit.allowedKinds
  }
  return undefined
}

function vaultAllowedForKind(kind: ProjectKind): boolean {
  // The Vault page is a child of the "credentials" nav item; the kind gate
  // lives on the parent. Fall back to the child in case that ever moves.
  const allowed = navAllowedKinds("credentials") ?? navAllowedKinds("vault")
  return !allowed || allowed.length === 0 || allowed.includes(kind)
}

// ── Empty state: 1-2-3 stepper ──────────────────────────────────────────────

const VAULT_STEPS: ReadonlyArray<{ icon: typeof KeyRound; title: string; body: React.ReactNode }> = [
  {
    icon: KeyRound,
    title: "Store a credential",
    body: "Save the API key or token once. It's encrypted at rest and never shown again.",
  },
  {
    icon: Ticket,
    title: "Issue a lease to an agent",
    body: "Hand the agent a short-lived lease instead of the raw secret. Revoke it any time.",
  },
  {
    icon: Braces,
    title: "Reference it from agent config",
    body: (
      <>
        Put the lease URI (<code className="font-mono text-foreground">agentum://SECRET/…</code>) where the
        secret would go. The Lupid SDK swaps in the live value at request time.
      </>
    ),
  },
]

function VaultGettingStarted({
  canStore,
  onStore,
}: {
  canStore: boolean
  onStore: () => void
}) {
  return (
    <div
      data-testid="vault-getting-started"
      className="mx-6 my-4 rounded-lg border border-dashed border-border bg-card px-6 py-8"
    >
      <div className="mx-auto flex max-w-2xl flex-col items-center gap-6 text-center">
        <div className="flex flex-col gap-1">
          <p className="text-subhead font-semibold text-foreground">No credentials stored yet</p>
          <p className="text-body text-fg-secondary">
            Three steps take an agent from a raw API key to a lease it can&apos;t leak.
          </p>
        </div>
        <ol className="grid w-full gap-3 text-left sm:grid-cols-3">
          {VAULT_STEPS.map((step, i) => {
            const Icon = step.icon
            return (
              <li
                key={step.title}
                data-testid={`vault-step-${i + 1}`}
                className="flex flex-col gap-2 rounded-md border border-border bg-surface-2 p-3"
              >
                <div className="flex items-center gap-2">
                  <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-primary/10 font-sans text-meta font-semibold text-primary tabular-nums">
                    {i + 1}
                  </span>
                  <Icon className="size-4 text-fg-tertiary" aria-hidden />
                  <span className="text-body font-medium text-foreground">{step.title}</span>
                </div>
                <p className="text-meta text-fg-secondary">{step.body}</p>
              </li>
            )
          })}
        </ol>
        <div className="flex flex-col items-center gap-2">
          {canStore ? (
            <Button size="sm" data-testid="vault-store-first-btn" onClick={onStore}>
              <KeyRound className="size-3.5" aria-hidden /> Store your first credential
            </Button>
          ) : (
            <p className="text-meta text-fg-tertiary" data-testid="vault-store-first-denied">
              Storing a credential needs the Admin role. Ask a workspace admin to add the first one.
            </p>
          )}
          <p className="text-meta text-fg-tertiary">
            Shortcut: press <kbd className="rounded bg-muted/60 px-1 py-0.5 font-mono text-meta">S</kbd> to
            store, <kbd className="rounded bg-muted/60 px-1 py-0.5 font-mono text-meta">N</kbd> to issue.
          </p>
        </div>
      </div>
    </div>
  )
}

// ── Vault Page ───────────────────────────────────────────────────────────────

function VaultPageInner({ agentId }: { agentId: string }) {
  const { project } = useProjectContext()
  const qc = useQueryClient()

  // UI state
  const [selectedService, setSelectedService] = useState<string | null>(null)
  const [now, setNow] = useState(() => new Date())
  const [storePanelOpen, setStorePanelOpen] = useState(false)
  const [issuePanelOpen, setIssuePanelOpen] = useState(false)
  const [issuePanelService, setIssuePanelService] = useState<string | undefined>(undefined)
  // Queue of issued-credential banners. Each issued secret is shown exactly
  // once and must be copied before dismissal; queuing (rather than a single
  // slot) means issuing a second lease never silently discards the first
  // un-copied secret.
  const [issuedLeases, setIssuedLeases] = useState<IssueLeaseData[]>([])

  // Tick clock every 10s for TTL display
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 10_000)
    return () => clearInterval(id)
  }, [])

  // Keyboard shortcuts
  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      // Ignore if focus is inside an input/textarea/select
      const tag = (e.target as HTMLElement)?.tagName?.toLowerCase()
      if (tag === "input" || tag === "textarea" || tag === "select") return

      if (e.key === "s" && !e.metaKey && !e.ctrlKey) {
        setStorePanelOpen((v) => !v)
        setIssuePanelOpen(false)
      } else if (e.key === "n" && !e.metaKey && !e.ctrlKey) {
        setIssuePanelOpen((v) => !v)
        setStorePanelOpen(false)
      } else if (e.key === "Escape") {
        setStorePanelOpen(false)
        setIssuePanelOpen(false)
      }
    }
    document.addEventListener("keydown", handleKey)
    return () => document.removeEventListener("keydown", handleKey)
  }, [])

  // Vault leases query, scoped to this project's agent. Previously this query
  // was unfiltered, surfacing every lease across the tenant (a latent scoping
  // bug under the flat /vault page). The backend accepts `agent_id`
  // (frontend/lib/api.ts:536 → vault/leases).
  const { data, isLoading, isFetching } = useQuery({
    queryKey: ["project", project.project_id, "vault-leases"],
    queryFn: () => api.vault.leases(project.workspace_id, project.project_id, { agent_id: agentId, limit: 200 }),
    refetchInterval: 30_000,
    staleTime: 20_000,
    refetchIntervalInBackground: false,
    retry: false,
  })

  // Stored-credentials query, scoped to this project's agent. The tab used to
  // derive EVERY surface (rail, empty-state, issue picker) from leases only —
  // so a stored-but-unleased credential was invisible and the "No credentials
  // stored yet" empty-state actually counted services-with-leases. The
  // backend route + `api.vault.credentials()` are live; `list_credentials`
  // returns metadata only (no secret value).
  const { data: credentialsData, isLoading: credentialsLoading } = useQuery({
    queryKey: ["project", project.project_id, "vault-credentials"],
    queryFn: () => api.vault.credentials(project.workspace_id, project.project_id, { agent_id: agentId }),
    refetchInterval: 30_000,
    staleTime: 20_000,
    refetchIntervalInBackground: false,
    retry: false,
  })

  // Agents query — kept tenant-wide so the inline panel pickers (store /
  // issue) can still surface the operator's other agents for cross-agent
  // operations. The leases query above is project-scoped.
  const { data: agentsData } = useQuery({
    queryKey: ["agents-all"],
    queryFn: () => api.workspaces.agents.list(project.workspace_id, { limit: 500 }),
    staleTime: 5 * 60_000,
    gcTime: 10 * 60_000,
  })

  const leases: LeaseRecord[] = data?.leases ?? []
  const leasesTotal: number | undefined = data?.total
  const isTruncated = typeof leasesTotal === "number" && leasesTotal > leases.length
  const credentials: CredentialRecord[] = useMemo(
    () => credentialsData?.credentials ?? [],
    [credentialsData],
  )
  const agents = agentsData?.agents ?? []
  // Nothing stored and nothing leased → show the 1-2-3 getting-started
  // stepper instead of two empty panes. Loading keeps the regular chrome.
  const isEmptyVault =
    !isLoading && !credentialsLoading && credentials.length === 0 && leases.length === 0

  // Build agentNames lookup
  const agentNames = useMemo(() => {
    const map: Record<string, string> = {}
    for (const a of agents) {
      map[a.agent_id] = a.name
    }
    return map
  }, [agents])

  // Existing services for autocomplete in both panels — the UNION of stored
  // credentials and leased services, so a stored-but-unleased credential is
  // still offered for issue (no more raw 404 on a freshly-stored secret).
  const existingServices = useMemo(
    () =>
      Array.from(
        new Set([
          ...credentials.map((c) => c.service_name),
          ...leases.map((l) => l.service_name),
        ]),
      ),
    [credentials, leases]
  )

  // Track which leases are currently being revoked
  const [revoking, setRevoking] = useState<Set<string>>(new Set())

  // Revoke mutation
  const revokeMutation = useMutation({
    mutationFn: (leaseId: string) => api.vault.revoke(project.workspace_id, project.project_id, leaseId),
    onMutate: (leaseId) => {
      setRevoking((prev) => new Set([...prev, leaseId]))
    },
    onSuccess: (_data, leaseId) => {
      toast.success("Lease revoked")
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "vault-leases"], exact: false })
      setRevoking((prev) => {
        const next = new Set(prev)
        next.delete(leaseId)
        return next
      })
    },
    onError: (e: Error, leaseId) => {
      toast.error(e.message)
      setRevoking((prev) => {
        const next = new Set(prev)
        next.delete(leaseId)
        return next
      })
    },
  })

  const handleRevoke = useCallback(
    async (leaseId: string): Promise<void> => {
      return new Promise((resolve, reject) => {
        revokeMutation.mutate(leaseId, {
          onSuccess: () => resolve(),
          onError: (e) => reject(e),
        })
      })
    },
    [revokeMutation]
  )

  return (
    <div data-testid="vault-page" className="flex flex-col h-full overflow-hidden">
      {/* Health strip */}
      <VaultHealthStrip leases={leases} now={now} isLoading={isLoading} />

      {/* Page header */}
      <div className="flex items-center justify-between px-6 pt-5 pb-4 shrink-0">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Vault</h1>
          <p className="text-body text-muted-foreground mt-0.5">
            Encrypted credentials your agent uses through short-lived leases, never the raw secret.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className="hidden lg:inline text-meta text-fg-tertiary mr-1"
            data-testid="vault-shortcut-hints"
            aria-hidden
          >
            <kbd className="rounded bg-muted/60 px-1 py-0.5 font-mono text-meta">S</kbd> store ·{" "}
            <kbd className="rounded bg-muted/60 px-1 py-0.5 font-mono text-meta">N</kbd> issue
          </span>
          <PermissionGate minRole="admin">
            <button
              type="button"
              data-testid="store-credential-btn"
              onClick={() => {
                setStorePanelOpen((v) => !v)
                setIssuePanelOpen(false)
              }}
              className={`px-3 py-1.5 text-body font-medium rounded-md border transition-all ${
                storePanelOpen
                  ? "border-teal-400/60 bg-teal-400/10 text-teal-400"
                  : "border-border hover:border-teal-400/40 hover:bg-teal-400/5 text-foreground"
              }`}
            >
              Store Credential
            </button>
          </PermissionGate>
          <PermissionGate minRole="operator">
            <button
              type="button"
              data-testid="issue-lease-btn"
              onClick={() => {
                setIssuePanelOpen((v) => !v)
                setStorePanelOpen(false)
                setIssuePanelService(undefined)
              }}
              className={`px-3 py-1.5 text-body font-medium rounded-md border transition-all ${
                issuePanelOpen
                  ? "border-teal-400/60 bg-teal-400/10 text-teal-400"
                  : "border-border hover:border-teal-400/40 hover:bg-teal-400/5 text-foreground"
              }`}
            >
              Issue Lease
            </button>
          </PermissionGate>
          <button
            type="button"
            data-testid="refresh-btn"
            onClick={() => qc.invalidateQueries({ queryKey: ["project", project.project_id, "vault-leases"] })}
            disabled={isFetching}
            className="p-1.5 rounded-md border border-border hover:bg-muted/40 text-muted-foreground hover:text-foreground transition-colors disabled:opacity-40"
            aria-label="Refresh vault leases"
            title="Refresh leases"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* Store credential panel — slides down */}
      <StoreCredentialPanel
        wsId={project.workspace_id}
        pId={project.project_id}
        open={storePanelOpen}
        onClose={() => setStorePanelOpen(false)}
        agentId={agentId}
        agentName={agentNames[agentId]}
        onSuccess={() => {
          qc.invalidateQueries({ queryKey: ["project", project.project_id, "vault-leases"] })
          qc.invalidateQueries({ queryKey: ["project", project.project_id, "vault-credentials"] })
        }}
        existingServices={existingServices}
      />

      {/* Issue lease panel — slides down */}
      <IssueLeasePanel
        wsId={project.workspace_id}
        pId={project.project_id}
        open={issuePanelOpen}
        onClose={() => {
          setIssuePanelOpen(false)
          setIssuePanelService(undefined)
        }}
        preselectedService={issuePanelService}
        agentId={agentId}
        agentName={agentNames[agentId]}
        existingServices={existingServices}
        onSuccess={(leaseData) => {
          qc.invalidateQueries({ queryKey: ["project", project.project_id, "vault-leases"] })
          setIssuedLeases((prev) => [
            leaseData,
            ...prev.filter((l) => l.lease_id !== leaseData.lease_id),
          ])
        }}
      />

      {/* Issued credential banners — one per issued secret, each shown once and
          dismissed individually so no un-copied secret is silently lost. */}
      {issuedLeases.map((lease) => (
        <IssuedCredentialBanner
          key={lease.lease_id}
          data={lease}
          onDismiss={() =>
            setIssuedLeases((prev) => prev.filter((l) => l.lease_id !== lease.lease_id))
          }
        />
      ))}

      {isEmptyVault ? (
        <div className="flex-1 overflow-y-auto">
          <PermissionGate
            minRole="admin"
            fallback={<VaultGettingStarted canStore={false} onStore={() => undefined} />}
          >
            <VaultGettingStarted
              canStore
              onStore={() => {
                setStorePanelOpen(true)
                setIssuePanelOpen(false)
              }}
            />
          </PermissionGate>
        </div>
      ) : (
      /* Two-column layout */
      <div className="flex flex-1 overflow-hidden gap-0 min-h-0">
        {/* Left rail */}
        <CredentialRail
          leases={leases}
          credentials={credentials}
          selectedService={selectedService}
          onSelectService={setSelectedService}
          now={now}
          agentNames={agentNames}
          onIssue={(svc) => {
            setIssuePanelService(svc)
            setIssuePanelOpen(true)
            setStorePanelOpen(false)
          }}
          isTruncated={isTruncated}
        />

        {/* Main feed — keyed on selectedService so search/scroll resets on context switch */}
        <div className="flex-1 overflow-y-auto px-5 py-4">
          <LeaseFeed
            key={selectedService ?? "_all"}
            leases={leases}
            selectedService={selectedService}
            now={now}
            agentNames={agentNames}
            onRevoke={handleRevoke}
            revoking={revoking}
            total={leasesTotal}
          />
        </div>
      </div>
      )}
    </div>
  )
}

export default function VaultPage() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically, so `agent_id` is always present;
  // `?? ""` is a dead-but-safe narrowing fallback.
  const { project } = useProjectContext()
  const kind: ProjectKind = project.kind ?? "agent"
  if (!vaultAllowedForKind(kind)) {
    const base = `/workspaces/${project.workspace_id}/projects/${project.project_id}`
    return (
      <div data-testid="vault-page">
        <EmptyState
          variant="page"
          tone="locked"
          icon={ENTITY_ICONS.vault}
          title="Vault is for SDK agents"
          description="Devices use device certificates issued at enrollment, so there is nothing to store or lease here."
          primaryAction={{ label: "View devices", href: `${base}/devices`, testId: "vault-kind-guard-devices" }}
          testId="vault-kind-guard"
        />
      </div>
    )
  }
  return <VaultPageInner agentId={project.agent_id ?? ""} />
}
