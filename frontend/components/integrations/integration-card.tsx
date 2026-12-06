"use client"

/**
 * Single card surface for the Add-ons marketplace (project and workspace).
 *
 * State mapping is delegated to `computeCardState()` so the visual
 * priority logic (mandatory > tier-locked > dependency-unmet >
 * inherited > enabled-here > recommended > available) is unit-testable
 * in isolation.
 *
 * UX-51: every card shows exactly ONE state pill — On · Off · Managed by
 * deployment · Coming soon — plus an optional plain-language qualifier
 * ("From workspace", "Requires Sink Dispatcher", "Needs the Pro plan"), and
 * one matching action. The enforcement posture (`enforcement_status`) folds
 * into that pill: `plane_level` → "Managed by deployment" (explained in a
 * tooltip, no fake toggle); `planned` → "Coming soon". There is no separate
 * "Enforced" badge any more, so "Enforced" never sits next to "Add".
 *
 * W5P-T4: one state per card. An add-on that is off but whose signal hasn't
 * been seen yet reads "Off" plus one hint ("Takes effect once an agent in this
 * workspace makes MCP calls") — never "Off" + "Waiting for activity" + "Not
 * yet observed" together. "Waiting for activity" is reserved for an add-on
 * turned ON at this scope that hasn't seen its signal yet; an inherited card
 * keeps its "From workspace" / "Customized here" qualifier and relies on the
 * "Starts working once …" hint instead. Backend reasons are written for
 * one agent ("this agent"); `scopeAwareReason()` rewrites them for the scope
 * being viewed. Every card has the same footer band: the action(s) — or a
 * one-line note when nothing can be done here — on the left, the plan label
 * on the right.
 *
 * CTAs:
 *   - All write CTAs wrap in `<ActionGate>` with the appropriate
 *     PascalCase action string (`ProjectAddonConfigure`,
 *     `WorkspaceAddonConfigure`, `TenantSettingsWrite` per scope —
 *     there is no `TenantAddonWrite` in the vocabulary; tenant addon
 *     writes gate on TenantSettingsWrite by precedent).
 *   - Add / Configure → opens the IntegrationAddDrawer (or one-click
 *     enables when the add-on has no required config).
 *   - Turn off → ConfirmActionDialog, then the disable mutation.
 *   - Customize here (project) → opens IntegrationOverrideDrawer.
 *   - Dismiss → optimistic POST to /dismiss-recommendation.
 *
 * `data-testid` attributes:
 *   - card root: `integration-card-${addon.id}`
 *   - primary CTA: `integration-card-cta-${addon.id}`
 *   - state pill (pill + qualifier): `integration-card-state-${addon.id}`
 *   - deployment-managed chip: `integration-card-plane-note-${addon.id}`
 *   - footer band (always rendered): `integration-card-footer-${addon.id}`;
 *     its plain-language note when there is no action:
 *     `integration-card-footer-note-${addon.id}`; plan label (always the
 *     footer's right edge): `integration-card-tier-${addon.id}`
 *   - activation hint / not-applicable reason: `integration-card-reason-${addon.id}`
 *   - hidden hooks: `addon-card-${id}`, `addon-applicability-${token}`,
 *     `addon-enforcement-${status}` (not rendered visibly or to assistive
 *     tech — they exist for the Playwright live suites).
 */

import { useMemo, useState, type ReactNode } from "react"
import dynamic from "next/dynamic"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { toast } from "sonner"
import {
  CircleCheck,
  CircleDashed,
  Clock,
  Hourglass,
  Layers,
  Star,
  type LucideIcon,
} from "lucide-react"

import { api } from "@/lib/api"
import { humanizeAddonKey, sentenceCase } from "@/lib/humanize"
import type { Intent } from "@/lib/status"
import type {
  AddonCatalogEntry,
  AddonRollupEntry,
  EffectiveAddonsResponse,
  Project,
  ProjectKind,
} from "@/lib/types"
import type { Action, ScopeKind } from "@/lib/actions"
import { useTenantTier } from "@/hooks/use-tenant-tier"
import { ActionGate } from "@/components/action-gate"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { Button, buttonVariants } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { StatusBadge } from "@/components/ui/status-badge"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { IntegrationIcon } from "@/components/integrations/integration-icon"
import {
  computeCardState,
  type CardState,
  type EffectiveAddonValue,
} from "@/components/integrations/integration-card-state"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { cn } from "@/lib/utils"

const IntegrationAddDrawer = dynamic(
  () =>
    import("@/components/integrations/integration-add-drawer").then(
      (m) => m.IntegrationAddDrawer,
    ),
  { ssr: false },
)

const IntegrationOverrideDrawer = dynamic(
  () =>
    import("@/components/integrations/integration-override-drawer").then(
      (m) => m.IntegrationOverrideDrawer,
    ),
  { ssr: false },
)

export interface IntegrationCardProps {
  addon: AddonCatalogEntry
  effective: EffectiveAddonValue | undefined
  scope: { kind: ScopeKind; id: string }
  rollup?: AddonRollupEntry | undefined
  /** Invoked when user requests a scope switch (e.g. "Enable parent" CTA). */
  onScopeChange?: (next: { kind: ScopeKind; id?: string }) => void
  /** Called after a successful mutation so the parent can invalidate. */
  onMutated?: () => void
  /**
   * Render variant.
   *   - "grid"  (default): the full marketplace card.
   *   - "strip": compact variant used by the project-home recommended
   *     integrations strip — drops the rollup badge + secondary footer
   *     metadata for a slimmer card. Additive; default `"grid"`
   *     preserves the existing marketplace behavior.
   */
  mode?: "grid" | "strip"
  /**
   * When the card is rendered at project scope, pass the project's
   * governance mode so `computeCardState` can return `kind-mismatch` for
   * addons whose `allowed_kinds` excludes the project. Omit at workspace
   * / tenant scope — the kind concept doesn't apply there and the helper
   * short-circuits.
   */
  projectKind?: ProjectKind
  /**
   * The catalog the card was rendered from. Used to show dependency names
   * ("Requires Endpoint Shield Daemon") instead of raw add-on keys. Without
   * it, `humanizeAddonKey` title-cases the key's last segment.
   */
  catalog?: ReadonlyArray<AddonCatalogEntry>
}

function configureActionForScope(scopeKind: ScopeKind): Action {
  switch (scopeKind) {
    case "tenant":
      // No `TenantAddonWrite` in the action vocabulary; tenant-scope
      // addon writes piggyback on the broader settings-write action.
      return "TenantSettingsWrite"
    case "workspace":
      return "WorkspaceAddonConfigure"
    case "project":
      return "ProjectAddonConfigure"
  }
}

function enableActionForScope(scopeKind: ScopeKind): Action {
  switch (scopeKind) {
    case "tenant":
      return "TenantSettingsWrite"
    case "workspace":
      return "WorkspaceAddonEnable"
    case "project":
      return "ProjectAddonEnable"
  }
}

function disableActionForScope(scopeKind: ScopeKind): Action {
  switch (scopeKind) {
    case "tenant":
      return "TenantSettingsWrite"
    case "workspace":
      return "WorkspaceAddonDisable"
    case "project":
      return "ProjectAddonDisable"
  }
}

/**
 * Map a card state to the honest 4+1 applicability token used by the
 * Playwright live test (`data-testid="addon-applicability-<state>"`).
 *   - mandatory                                 → "mandatory"
 *   - enabled-here / inherited (enabled)        → "applicable_enabled"
 *   - available / recommended / dependency / …  → "applicable_available"
 *   - not-applicable                            → "not_applicable"
 *   - dormant                                   → "unknown"
 * The kind-mismatch / tier-locked / loading states are pre-applicability
 * gates; they fold into the closest honest bucket so the attribute is always
 * present for the test to assert.
 */
function applicabilityToken(state: CardState): string {
  switch (state.kind) {
    case "mandatory":
      return "mandatory"
    case "enabled-here":
    case "inherited":
      return "applicable_enabled"
    case "not-applicable":
    case "kind-mismatch":
      return "not_applicable"
    case "dormant":
      return "unknown"
    case "available":
    case "recommended":
    case "dependency-unmet":
    case "tier-locked":
    case "loading":
      return "applicable_available"
  }
}

// ── Catalog copy ──────────────────────────────────────────────────────────

/**
 * Internal ticket / spec codes that leak into backend catalog copy
 * ("Endpoint-side audit shipping (R07A encrypted-at-rest)"). Matches only
 * the shapes the catalog actually uses — one capital + two digits with an
 * optional suffix (R07A, S01, M02, A01–A04), `WS-11` / `WS-MC-02`,
 * `OPEN-37`, `Spec 5` / `Spec-3`, `ADR-0011` — so real names (S3, EC2,
 * Ed25519, OCSF) survive.
 */
const TICKET_CODE =
  String.raw`(?:[A-Z]\d{2}[A-Z]?(?:\s*[–-]\s*[A-Z]\d{2}[A-Z]?)?|WS(?:-[A-Z]+)?-\d+|OPEN-\d+|Spec[\s-]\d+|ADR-\d+)`
/** One code, or a `/`- or `,`-separated run of them ("S01/S02/S03"). */
const TICKET_CODE_RE = new RegExp(
  String.raw`\b${TICKET_CODE}(?:\s*[/,]\s*${TICKET_CODE})*\b`,
  "g",
)

/** Strip ticket codes from catalog copy and tidy the punctuation left behind. */
export function cleanCatalogCopy(text: string | null | undefined): string {
  if (!text) return ""
  return text
    .replace(TICKET_CODE_RE, "")
    .replace(/\(\s*[,/;]?\s*\)/g, "")
    .replace(/\(\s+/g, "(")
    .replace(/\s+\)/g, ")")
    .replace(/\s{2,}/g, " ")
    .replace(/\s+([.,;:])/g, "$1")
    .trim()
}

// ── State pill ────────────────────────────────────────────────────────────

/** The four card states the pill can show (UX-51). */
export type AddonPillStatus = "on" | "off" | "managed" | "soon"

interface PillSpec {
  status: AddonPillStatus
  qualifier?: ReactNode
  qualifierIcon?: LucideIcon
  /** Plain-text version of the qualifier, used for the hover title. */
  qualifierText?: string
}

const PILL_STYLE: Record<
  AddonPillStatus,
  { intent: Intent; label: string; icon: LucideIcon }
> = {
  on: { intent: "ok", label: "On", icon: CircleCheck },
  off: { intent: "neutral", label: "Off", icon: CircleDashed },
  managed: { intent: "info", label: "Managed by deployment", icon: Layers },
  soon: { intent: "neutral", label: "Coming soon", icon: Clock },
}

/** "pro" → "Pro"; keeps the raw tier as text content (tests match on it). */
function TierName({ tier }: { tier: string }) {
  return <span className="capitalize">{tier}</span>
}

function otherKindLabel(projectKind: ProjectKind): string {
  return projectKind === "agent" ? "Endpoint" : "Agent"
}

/** Qualifier implied by the card state alone (before posture overrides). */
function qualifierForState(
  state: CardState,
  depName: (id: string) => string,
): Omit<PillSpec, "status"> {
  switch (state.kind) {
    case "mandatory":
      return { qualifier: "Required", qualifierText: "Required" }
    case "inherited": {
      if (state.hasOverride) {
        return { qualifier: "Customized here", qualifierText: "Customized here" }
      }
      const text =
        state.inheritedFrom === "workspace"
          ? "From workspace"
          : state.inheritedFrom === "tenant"
            ? "From tenant default"
            : "On by default"
      return { qualifier: text, qualifierText: text }
    }
    case "recommended":
      return {
        qualifier: "Recommended",
        qualifierText: "Recommended",
        qualifierIcon: Star,
      }
    case "tier-locked":
      return {
        qualifier: (
          <>
            Needs the <TierName tier={state.requiredTier} /> plan
          </>
        ),
        qualifierText: `Needs the ${sentenceCase(state.requiredTier)} plan`,
      }
    case "dependency-unmet": {
      const text = `Requires ${depName(state.missingDependency)}`
      return { qualifier: text, qualifierText: text }
    }
    case "kind-mismatch": {
      const text = `${otherKindLabel(state.projectKind)} projects only`
      return { qualifier: text, qualifierText: text }
    }
    case "not-applicable":
      return { qualifier: "Doesn't apply here", qualifierText: "Doesn't apply here" }
    case "dormant":
      // Off: the pill says "Off" and the hint line says when it would take
      // effect. A "Waiting for activity" qualifier here would contradict the
      // pill (nothing is waiting — the add-on isn't on).
    case "enabled-here":
    case "available":
    case "loading":
      return {}
  }
}

/**
 * Whether the card state means the add-on is on (locked-on, on here, or
 * inherited on). Exported so the marketplace's section rule reads the same
 * state the pill does — not-applicable / tier-locked never count as on,
 * even when the effective toggle says `enabled`.
 */
export function isOnState(state: CardState): boolean {
  return (
    state.kind === "mandatory" ||
    state.kind === "enabled-here" ||
    state.kind === "inherited"
  )
}

/** Resolve the one pill for a card from its state + enforcement posture. */
export function pillForCard(
  state: CardState,
  enforcementStatus: "enforced" | "plane_level" | "planned" | undefined,
  depName: (id: string) => string = (id) => humanizeAddonKey(id),
  opts: {
    /**
     * The add-on is on but its signal hasn't been seen yet (backend
     * applicability `unknown`). Adds the "Waiting for activity" qualifier
     * only to an add-on turned on at this scope (`enabled-here`, which has
     * no qualifier of its own). An inherited card keeps "From workspace" /
     * "Customized here" — the hint line already says it's waiting. Ignored
     * for every other pill.
     */
    awaitingSignal?: boolean
  } = {},
): PillSpec {
  const base = qualifierForState(state, depName)
  if (enforcementStatus === "plane_level") {
    // Deployment-managed: the pill carries the whole story. Only keep the
    // qualifiers that say why it couldn't be used even if it were togglable.
    const keep =
      state.kind === "dependency-unmet" ||
      state.kind === "tier-locked" ||
      state.kind === "kind-mismatch" ||
      state.kind === "not-applicable"
    return { status: "managed", ...(keep ? base : {}) }
  }
  if (enforcementStatus === "planned") {
    if (isOnState(state)) {
      return {
        status: "soon",
        qualifier: "Turned on early",
        qualifierText: "Turned on early",
      }
    }
    return { status: "soon", ...base }
  }
  if (isOnState(state)) {
    if (opts.awaitingSignal && state.kind === "enabled-here") {
      return {
        status: "on",
        qualifier: "Waiting for activity",
        qualifierText: "Waiting for activity",
        qualifierIcon: Hourglass,
      }
    }
    return { status: "on", ...base }
  }
  return { status: "off", ...base }
}

// ── Scope-aware copy ──────────────────────────────────────────────────────

/** How the scope being viewed refers to "the agent(s)" in copy. */
function agentPhrase(scopeKind: ScopeKind): {
  subject: string
  possessive: string
} {
  switch (scopeKind) {
    case "project":
      return { subject: "this agent", possessive: "this agent's" }
    case "workspace":
      return {
        subject: "an agent in this workspace",
        possessive: "an agent's",
      }
    case "tenant":
      return { subject: "an agent in this tenant", possessive: "an agent's" }
  }
}

function capitalize(text: string): string {
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : text
}

/**
 * Rewrite a backend applicability reason for the scope being viewed. The
 * backend computes reasons per agent shape ("this agent makes MCP calls",
 * "this project's agent"); at workspace / tenant scope there is no single
 * agent, so the copy names "an agent in this workspace" instead. Project
 * scope keeps the wording. Always sentence case.
 */
export function scopeAwareReason(
  reason: string | null | undefined,
  scopeKind: ScopeKind,
): string {
  const text = cleanCatalogCopy(reason)
  if (!text) return ""
  if (scopeKind === "project") return capitalize(text)
  const { subject, possessive } = agentPhrase(scopeKind)
  return capitalize(
    text
      .replace(/\bthis project(?:'|’)s agent(?:'|’)s\b/gi, possessive)
      .replace(/\bthis project(?:'|’)s agent\b/gi, subject)
      .replace(/\bthis agent(?:'|’)s\b/gi, possessive)
      .replace(/\bthis agent\b/gi, subject),
  )
}

/**
 * The "when it takes effect" clause of a not-yet-observed reason
 * ("not yet observed — will activate when this agent makes MCP calls" →
 * "an agent in this workspace makes MCP calls"), or null when the reason
 * doesn't have that shape.
 */
function activationClause(
  reason: string | null | undefined,
  scopeKind: ScopeKind,
): string | null {
  const text = scopeAwareReason(reason, scopeKind)
  const m = /^(?:not yet observed\s*[—–-]+\s*)?(?:it\s+)?(?:will\s+activate|activates|will\s+start|starts)\s+(?:when|once)\s+(.+?)\.?$/i.exec(
    text,
  )
  if (!m || !m[1]) return null
  return m[1]
}

/**
 * One hint line for an add-on whose signal hasn't been seen yet.
 *   - off: "Takes effect once an agent in this workspace makes MCP calls."
 *   - on:  "Starts working once an agent in this workspace makes MCP calls."
 * Falls back to the scope-aware reason (minus the "Not yet observed —"
 * lead-in, which only restates the state) when it has another shape.
 */
export function activationHint(
  reason: string | null | undefined,
  scopeKind: ScopeKind,
  isOn: boolean,
): string {
  const clause = activationClause(reason, scopeKind)
  if (clause) {
    return `${isOn ? "Starts working" : "Takes effect"} once ${clause}.`
  }
  const text = scopeAwareReason(reason, scopeKind).replace(
    /^not yet observed\s*[—–-]+\s*/i,
    "",
  )
  return capitalize(text)
}

const MANAGED_TOOLTIP =
  "Your deployment turns this on or off, not this page. Ask whoever runs your Lupid deployment to change it."

function StatePill({
  pill,
  addonId,
}: {
  pill: PillSpec
  addonId: string
}) {
  const style = PILL_STYLE[pill.status]
  const QualifierIcon = pill.qualifierIcon
  const badge = (
    <StatusBadge
      intent={style.intent}
      label={style.label}
      icon={style.icon}
      data-pill-status={pill.status}
      testId={
        pill.status === "managed"
          ? `integration-card-plane-note-${addonId}`
          : undefined
      }
    />
  )
  return (
    <span
      data-testid={`integration-card-state-${addonId}`}
      data-pill-status={pill.status}
      className="inline-flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1"
    >
      {pill.status === "managed" ? (
        <Tooltip>
          <TooltipTrigger
            render={
              <button
                type="button"
                aria-label={`Managed by deployment. ${MANAGED_TOOLTIP}`}
                className="inline-flex cursor-default rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {badge}
              </button>
            }
          />
          <TooltipContent>{MANAGED_TOOLTIP}</TooltipContent>
        </Tooltip>
      ) : (
        badge
      )}
      {pill.qualifier && (
        <span
          className="inline-flex min-w-0 items-center gap-1 text-meta text-fg-secondary"
          title={pill.qualifierText}
        >
          {QualifierIcon && (
            <QualifierIcon className="size-3 shrink-0" aria-hidden />
          )}
          <span className="truncate">{pill.qualifier}</span>
        </span>
      )}
    </span>
  )
}

function scopeConsequence(scopeKind: ScopeKind, name: string): string[] {
  switch (scopeKind) {
    case "project":
      return [`${name} stops for this project.`]
    case "workspace":
      return [
        `${name} stops for every project in this workspace.`,
        "Projects that turned it on themselves keep it.",
      ]
    case "tenant":
      return [`${name} stops for every workspace that follows the tenant default.`]
  }
}

const PLANNED_TOOLTIP =
  "Not enforced yet. Turning it on now records your choice; it takes effect when the add-on is released."

export function IntegrationCard({
  addon,
  effective,
  scope,
  rollup,
  onScopeChange,
  onMutated,
  mode = "grid",
  projectKind,
  catalog,
}: IntegrationCardProps) {
  const router = useRouter()
  const queryClient = useQueryClient()
  const [showAddDrawer, setShowAddDrawer] = useState(false)
  const [showOverrideDrawer, setShowOverrideDrawer] = useState(false)
  const [confirmDisable, setConfirmDisable] = useState(false)

  // Project archetype is only relevant when viewing a project scope —
  // and we need it to compute the "recommended" state. Skip the fetch
  // at other scopes; the recommended pill never shows there anyway.
  const projectQuery = useQuery<Project>({
    queryKey: ["project", scope.id, "for-archetype"],
    queryFn: async () => {
      // We have the project_id but not the workspace_id at this point.
      // Use the workspaces list to resolve; rare path so an O(N) scan
      // is cheap. If lookup fails (project moved / deleted), archetype
      // stays undefined and "recommended" falls back to "available".
      const all = await api.workspaces.list()
      for (const ws of all.workspaces) {
        const projects = await api.projects.list(ws.workspace_id)
        const found = projects.projects.find(
          (p: Project) => p.project_id === scope.id,
        )
        if (found) return found
      }
      throw new Error("project not found")
    },
    enabled: scope.kind === "project" && !!scope.id,
    staleTime: 5 * 60 * 1000,
    retry: false,
  })

  // Pull effective-map for dependency checks. We have only this card's
  // entry; for `requires` resolution we need the full map. Re-read it
  // from the query cache (already populated by the page).
  const effectiveMap = useMemo(() => {
    const cached = queryClient.getQueryData<EffectiveAddonsResponse>([
      "addons",
      "effective",
      scope.kind,
      scope.id,
    ])
    return cached?.addons
  }, [queryClient, scope.kind, scope.id])

  // The operator's real tenant tier, from the operator-self-readable
  // GET /tenants/:id. Empty "" while loading / on error → tierAtLeast()
  // fail-opens (no false tier-locks). Tier is advisory in v1; enforcement
  // is a deferred v1.5 backend gate.
  const tenantTier = useTenantTier()

  const state: CardState = useMemo(
    () =>
      computeCardState(
        addon,
        effective,
        effectiveMap,
        projectQuery.data?.archetype,
        tenantTier,
        scope.kind,
        projectKind,
      ),
    [
      addon,
      effective,
      effectiveMap,
      projectQuery.data?.archetype,
      tenantTier,
      scope.kind,
      projectKind,
    ],
  )

  // ── Mutations ──────────────────────────────────────────────────────
  // Turn off goes through a confirmation. Enable was historically
  // drawer-only, but per UX feedback we now do one-click enable when:
  //   (a) the calling scope is already locked (we're on a project /
  //       workspace add-ons page — the operator can't pick a
  //       different scope here anyway), AND
  //   (b) the addon's `config_schema` has no `required` fields (so
  //       there's nothing for the operator to fill in before enable).
  // Addons with required config still open the drawer so the operator
  // can fill the endpoint / webhook URL / KMS key ARN / etc.
  const hasRequiredConfig = useMemo(() => {
    // Backend serializes `config_schema` as a parsed JSON object on
    // GET /api/v1/addons/catalog. Defensive: accept both shapes since
    // older callers / tests may stub the string form.
    try {
      const raw = addon.config_schema as unknown
      let parsed: { required?: unknown } | null = null
      if (typeof raw === "string") {
        parsed = JSON.parse(raw || "{}")
      } else if (raw && typeof raw === "object") {
        parsed = raw as { required?: unknown }
      }
      if (!parsed) return false
      return Array.isArray(parsed.required) && parsed.required.length > 0
    } catch {
      // Defensive: malformed schema → fall back to drawer so we never
      // enable an addon whose contract we can't read.
      return true
    }
  }, [addon.config_schema])

  const kindMismatchToast = () =>
    projectKind
      ? `This add-on isn't available for ${projectKind} projects. Refresh to see the current catalog.`
      : null

  // Addon enable/disable route through Revisions at the project tier;
  // workspace + tenant tiers may also queue depending on operator role.
  // The shared helper surfaces the toast with a `View` action when a
  // project context is available.
  const enableMutation = useMutation({
    mutationFn: () => {
      if (scope.kind === "project") {
        const wsId = projectQuery.data?.workspace_id
        if (!wsId) throw new Error("missing workspace_id")
        return api.addons.patchProject(wsId, scope.id, addon.id, {
          enabled: true,
        })
      }
      if (scope.kind === "workspace") {
        return api.addons.patchWorkspace(scope.id, addon.id, {
          enabled: true,
        })
      }
      return api.addons.patchTenant(addon.id, { enabled: true })
    },
    onSuccess: (raw) => {
      const wsId =
        scope.kind === "project" ? projectQuery.data?.workspace_id ?? null : null
      const pId = scope.kind === "project" ? scope.id : null
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: `${addon.name} turned on`,
        verbQueued: `Turning on ${addon.name} is waiting for approval`,
        onApplied: () => onMutated?.(),
        // Even on the queued path we want the host page to refresh its
        // rollup query so any "X pending revisions" badge updates.
        onQueued: () => onMutated?.(),
      })
    },
    onError: (err: Error) => {
      const kindMsg = err.message.includes("addon_kind_mismatch")
        ? kindMismatchToast()
        : null
      toast.error(kindMsg ?? err.message)
    },
  })

  /**
   * Smart "Add" click handler:
   *   - one-click enable when scope is locked + no required config
   *   - opens drawer otherwise (so operator can fill required fields)
   */
  const handleAdd = () => {
    if (hasRequiredConfig) {
      setShowAddDrawer(true)
      return
    }
    enableMutation.mutate()
  }

  const disableMutation = useMutation({
    mutationFn: () => {
      if (scope.kind === "project") {
        const wsId = projectQuery.data?.workspace_id
        if (!wsId) throw new Error("missing workspace_id")
        return api.addons.patchProject(wsId, scope.id, addon.id, {
          enabled: false,
        })
      }
      if (scope.kind === "workspace") {
        return api.addons.patchWorkspace(scope.id, addon.id, {
          enabled: false,
        })
      }
      return api.addons.patchTenant(addon.id, { enabled: false })
    },
    onSuccess: (raw) => {
      const wsId =
        scope.kind === "project" ? projectQuery.data?.workspace_id ?? null : null
      const pId = scope.kind === "project" ? scope.id : null
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: `${addon.name} turned off`,
        verbQueued: `Turning off ${addon.name} is waiting for approval`,
        onApplied: () => onMutated?.(),
        onQueued: () => onMutated?.(),
      })
    },
    // Defence in depth. The kind-filter in marketplace.tsx should prevent
    // kind-mismatched cards from ever reaching the grid, but if a stale
    // cache survives a project switch and the operator clicks Turn off,
    // surface the typed sentinel as a clear toast rather than a generic
    // error.
    onError: (err: Error) => {
      const kindMsg = err.message.includes("addon_kind_mismatch")
        ? kindMismatchToast()
        : null
      toast.error(kindMsg ?? err.message)
    },
  })

  const dismissMutation = useMutation({
    mutationFn: () => {
      const wsId = projectQuery.data?.workspace_id
      if (scope.kind !== "project" || !wsId) {
        throw new Error("Dismiss is project-scope only")
      }
      return api.addons.dismissRecommendation(wsId, scope.id, addon.id)
    },
    onMutate: async () => {
      // Optimistic: flip the card to Available locally by patching the
      // effective query cache.
      const key = ["addons", "effective", scope.kind, scope.id] as const
      await queryClient.cancelQueries({ queryKey: key })
      const previous =
        queryClient.getQueryData<EffectiveAddonsResponse>(key)
      if (previous) {
        const next: EffectiveAddonsResponse = {
          ...previous,
          addons: {
            ...previous.addons,
            [addon.id]: {
              ...(previous.addons[addon.id] ?? {
                enabled: false,
                source: "catalog",
                config: {},
              }),
              dismissed_recommendation: true,
            },
          },
        }
        queryClient.setQueryData(key, next)
      }
      return { previous }
    },
    onError: (_err, _vars, ctx) => {
      if (ctx?.previous) {
        queryClient.setQueryData(
          ["addons", "effective", scope.kind, scope.id],
          ctx.previous,
        )
      }
    },
    onSettled: () => onMutated?.(),
  })

  const handleUpgrade = () => {
    // Route to the billing page.
    router.push(`/tenant/billing`)
  }

  const depName = (id: string) => humanizeAddonKey(id, catalog)

  const handleEnableParent = () => {
    if (state.kind !== "dependency-unmet") return
    // Bring the dependency's card into view (it is on the same page) so the
    // operator can turn it on there; also notify the host page if it cares.
    if (typeof document !== "undefined") {
      const target = document.querySelector<HTMLElement>(
        `[data-testid="integration-card-${CSS.escape(state.missingDependency)}"]`,
      )
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "center" })
        const cta = target.querySelector<HTMLElement>(
          `[data-testid="integration-card-cta-${CSS.escape(state.missingDependency)}"]`,
        )
        cta?.focus({ preventScroll: true })
      }
    }
    onScopeChange?.({ kind: scope.kind, id: scope.id })
  }

  // ── Render ─────────────────────────────────────────────────────────
  const actionScope = { kind: scope.kind, id: scope.id }
  const cfgAction = configureActionForScope(scope.kind)
  const enableAction = enableActionForScope(scope.kind)
  const disableAction = disableActionForScope(scope.kind)

  const applicabilityState = applicabilityToken(state)
  const isNotApplicable = state.kind === "not-applicable"
  // INTEG-C1 follow-up: resolve the enforcement posture from the catalog
  // entry first, falling back to the project-effective entry. The backend
  // ships `enforcement_status` on BOTH /addons/catalog and
  // /addons/effective/:projectId, but the marketplace data path can hand the
  // card a catalog entry whose posture is absent at runtime (stale bare-key
  // cache surviving a project switch, a kind-filtered partial payload, etc.).
  const enforcementStatus = addon.enforcement_status ?? effective?.enforcement_status
  // Plane-level add-ons (forward-proxy, mcp-gateway, endpoint-*, byok, …)
  // are configured by the deployment. The per-scope toggle does NOT flip
  // the plane, so the card shows the "Managed by deployment" pill (with a
  // tooltip) and no enable/disable affordance at all.
  const isPlaneLevel = enforcementStatus === "plane_level"
  const isPlanned = enforcementStatus === "planned"
  // On, but the signal this add-on needs hasn't been seen yet (backend
  // applicability `unknown`). computeCardState resolves enabled-here /
  // inherited before dormant, so read the raw applicability here. It drives
  // the "Starts working once …" hint for every on card; the pill only swaps
  // in "Waiting for activity" for an enabled-here card (see pillForCard).
  const awaitingSignal =
    isOnState(state) &&
    state.kind !== "mandatory" &&
    effective?.applicability === "unknown"
  const pill = pillForCard(state, enforcementStatus, depName, {
    awaitingSignal: awaitingSignal && !isPlaneLevel && !isPlanned,
  })

  const scopeNoun = scope.kind === "tenant" ? "tenant" : scope.kind
  const addLabel = enableMutation.isPending
    ? "Turning on…"
    : isPlanned
      ? "Turn on early"
      : hasRequiredConfig
        ? "Configure & add"
        : `Add to ${scopeNoun}`
  const addButton = (
    <ActionGate action={enableAction} scope={actionScope}>
      <Button
        size="sm"
        variant={isPlanned ? "outline" : "default"}
        onClick={handleAdd}
        disabled={enableMutation.isPending}
        title={isPlanned ? PLANNED_TOOLTIP : undefined}
        data-testid={`integration-card-cta-${addon.id}`}
      >
        {addLabel}
      </Button>
    </ActionGate>
  )

  const parentWsId =
    scope.kind === "project" ? projectQuery.data?.workspace_id : undefined
  const parentHref =
    state.kind === "inherited" &&
    state.inheritedFrom === "workspace" &&
    parentWsId
      ? `/workspaces/${parentWsId}/addons`
      : null

  const tagline = cleanCatalogCopy(addon.tagline)
  // One hint line, worded for the scope being viewed (no "this agent" at
  // workspace scope):
  //   - not applicable → the backend reason;
  //   - off, signal not seen yet (dormant) → "Takes effect once …";
  //   - on, signal not seen yet → "Starts working once …".
  // Deployment-managed cards skip the activation hint: the deployment, not
  // this page, decides when they run, and the pill + footer already say so.
  let reason = ""
  if (state.kind === "not-applicable") {
    reason = scopeAwareReason(state.reason, scope.kind)
  } else if (!isPlaneLevel && state.kind === "dormant") {
    reason = activationHint(state.reason, scope.kind, false)
  } else if (!isPlaneLevel && !isPlanned && awaitingSignal) {
    reason = activationHint(effective?.applicability_reason, scope.kind, true)
  }

  let footer: ReactNode = null
  if (!isPlaneLevel) {
    switch (state.kind) {
      case "mandatory":
        footer = (
          <Button
            variant="outline"
            size="sm"
            disabled
            title="Every project needs this add-on; it can't be turned off."
            data-testid={`integration-card-cta-${addon.id}`}
          >
            Can&apos;t be turned off
          </Button>
        )
        break
      case "enabled-here":
        footer = (
          <>
            <ActionGate action={cfgAction} scope={actionScope}>
              <Button
                size="sm"
                variant="outline"
                onClick={() => setShowAddDrawer(true)}
                data-testid={`integration-card-cta-${addon.id}`}
              >
                Configure
              </Button>
            </ActionGate>
            <ActionGate action={disableAction} scope={actionScope}>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setConfirmDisable(true)}
                disabled={disableMutation.isPending}
                data-testid={`integration-card-disable-${addon.id}`}
              >
                Turn off
              </Button>
            </ActionGate>
          </>
        )
        break
      case "inherited":
        footer = state.hasOverride ? (
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setShowOverrideDrawer(true)}
              data-testid={`integration-card-cta-${addon.id}`}
            >
              View changes
            </Button>
            {scope.kind === "project" && (
              <ActionGate action="ProjectAddonConfigure" scope={actionScope}>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    const wsId = projectQuery.data?.workspace_id
                    if (!wsId) return
                    // Revert: clear project override.
                    void api.addons
                      .patchProject(wsId, scope.id, addon.id, {
                        enabled: null,
                        config: {},
                      })
                      .then(() => onMutated?.())
                      .catch((err: unknown) =>
                        toast.error(
                          err instanceof Error ? err.message : String(err),
                        ),
                      )
                  }}
                  data-testid={`integration-card-revert-${addon.id}`}
                >
                  Revert to inherited
                </Button>
              </ActionGate>
            )}
          </>
        ) : scope.kind === "project" || parentHref ? (
          <>
            {scope.kind === "project" && (
              <ActionGate action="ProjectAddonConfigure" scope={actionScope}>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setShowOverrideDrawer(true)}
                  data-testid={`integration-card-cta-${addon.id}`}
                >
                  Customize here
                </Button>
              </ActionGate>
            )}
            {parentHref && (
              <Link
                href={parentHref}
                className={cn(buttonVariants({ variant: "ghost", size: "sm" }))}
                data-testid={`integration-card-view-parent-${addon.id}`}
              >
                View workspace setting
              </Link>
            )}
          </>
        ) : null
        break
      case "recommended":
        footer = (
          <>
            {addButton}
            {scope.kind === "project" && (
              <ActionGate action="ProjectAddonConfigure" scope={actionScope}>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => dismissMutation.mutate()}
                  disabled={dismissMutation.isPending}
                  data-testid={`integration-card-dismiss-${addon.id}`}
                >
                  Dismiss
                </Button>
              </ActionGate>
            )}
          </>
        )
        break
      case "available":
      case "dormant":
        // Dormant: declared intent counts — the operator may still enable
        // it, identical affordance to `available`. The qualifier + hint
        // carry the "activates when observed" framing.
        footer = addButton
        break
      case "tier-locked":
        footer = (
          <Button
            size="sm"
            variant="outline"
            onClick={handleUpgrade}
            data-testid={`integration-card-cta-${addon.id}`}
          >
            Upgrade to unlock
          </Button>
        )
        break
      case "dependency-unmet":
        footer = (
          <Button
            size="sm"
            variant="outline"
            onClick={handleEnableParent}
            data-testid={`integration-card-cta-${addon.id}`}
          >
            Turn on {depName(state.missingDependency)} first
          </Button>
        )
        break
      case "kind-mismatch":
        footer = (
          <Button
            size="sm"
            variant="outline"
            disabled
            title={`This add-on is only available for ${otherKindLabel(
              state.projectKind,
            ).toLowerCase()} projects.`}
            data-testid={`integration-card-cta-${addon.id}`}
          >
            Not available
          </Button>
        )
        break
      case "not-applicable":
        // Non-interactive: a disabled, reason-titled CTA so the card reads
        // as honestly off-limits rather than togglable.
        footer = (
          <Button
            size="sm"
            variant="outline"
            disabled
            title={reason || undefined}
            data-testid={`integration-card-cta-${addon.id}`}
          >
            Not applicable
          </Button>
        )
        break
      case "loading":
        footer = null
        break
    }
  }

  // Every card gets the same footer band. When there's nothing to do here,
  // the band says why (and where it can be changed) instead of vanishing.
  let footerNote: string | null = null
  if (!footer) {
    if (isPlaneLevel) {
      footerNote = "Set in your deployment, not here"
    } else if (state.kind === "inherited") {
      footerNote =
        scope.kind === "tenant"
          ? "A workspace or project can turn it off for itself"
          : "A project can turn it off for itself"
    }
  }
  const showTier = !!addon.tier_required && state.kind !== "tier-locked"

  return (
    <>
      <Card
        size={mode === "strip" ? "sm" : "default"}
        // Legacy root hook the existing marketplace / tier e2e suites match on.
        data-testid={`integration-card-${addon.id}`}
        // INTEG-A2: applicability-namespaced hook for the Playwright live test
        // asserting the honest 4+1 states. Carried as a data attribute on the
        // same root so we don't duplicate `data-testid` on one element.
        data-addon-card={`addon-card-${addon.id}`}
        data-applicability={applicabilityState}
        data-pill-status={pill.status}
        data-mode={mode}
        // Greyed + de-emphasized + non-interactive when the add-on does not
        // apply to this project's agent shape.
        className={cn(
          "scroll-mt-24",
          isNotApplicable && "opacity-60 grayscale-[0.4]",
        )}
        aria-disabled={isNotApplicable || undefined}
      >
        {/* Test hooks only: `hidden` keeps them out of the layout AND the
            accessibility tree, so no add-on key or raw token is ever read
            out (UX-51 / §2 principle 7). */}
        <span data-testid={`addon-card-${addon.id}`} hidden>
          {addon.id}
        </span>
        <span data-testid={`addon-applicability-${applicabilityState}`} hidden>
          {applicabilityState}
        </span>
        {enforcementStatus && (
          <span data-testid={`addon-enforcement-${enforcementStatus}`} hidden>
            {enforcementStatus}
          </span>
        )}
        <CardHeader className="flex flex-row items-start gap-3 space-y-0">
          <div className="rounded-md border bg-surface-2 p-2">
            <IntegrationIcon name={addon.icon_name} />
          </div>
          <div className="min-w-0 flex-1">
            <CardTitle className="truncate text-body font-medium">
              <span data-testid={`integration-card-title-${addon.id}`}>
                {addon.name}
              </span>
            </CardTitle>
            {tagline && (
              <CardDescription className="text-meta text-fg-secondary">
                {tagline}
              </CardDescription>
            )}
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <StatePill pill={pill} addonId={addon.id} />
            {mode !== "strip" && scope.kind !== "project" && rollup && (
              <span className="text-meta text-fg-tertiary">
                {rollup.enabled_workspace_count > 0 ||
                rollup.enabled_project_count > 0 ? (
                  <>
                    On in {rollup.enabled_workspace_count} workspace
                    {rollup.enabled_workspace_count === 1 ? "" : "s"},{" "}
                    {rollup.enabled_project_count} project
                    {rollup.enabled_project_count === 1 ? "" : "s"}
                  </>
                ) : (
                  <>Not on anywhere yet</>
                )}
              </span>
            )}
          </div>

          {/* Not-applicable reason or activation hint, worded for this
              scope. Dormant is deliberately NOT framed as "fix your
              manifest" — declared intent counts and the toggle stays
              available. */}
          {reason && (
            <p
              className="text-meta text-fg-secondary"
              data-testid={`integration-card-reason-${addon.id}`}
            >
              {reason}
            </p>
          )}
        </CardContent>
        {/* Uniform footer: actions (or a note) left, plan label right. The
            min height matches a small button so a note-only band is the same
            height as an action band. `mt-auto` pins it to the bottom of a
            stretched grid cell. */}
        <CardFooter
          className="mt-auto flex-wrap gap-x-3 gap-y-2"
          data-testid={`integration-card-footer-${addon.id}`}
        >
          <div className="flex min-h-7 min-w-0 flex-1 flex-wrap items-center gap-2">
            {footer ??
              (footerNote && (
                <span
                  className="text-meta text-fg-secondary"
                  data-testid={`integration-card-footer-note-${addon.id}`}
                >
                  {footerNote}
                </span>
              ))}
          </div>
          {showTier && addon.tier_required && (
            <span
              className="ml-auto shrink-0 text-meta text-fg-tertiary"
              data-testid={`integration-card-tier-${addon.id}`}
            >
              <TierName tier={addon.tier_required} /> plan
            </span>
          )}
        </CardFooter>
      </Card>

      <ConfirmActionDialog
        open={confirmDisable}
        onOpenChange={setConfirmDisable}
        title={`Turn off ${addon.name}?`}
        consequence={scopeConsequence(scope.kind, addon.name)}
        confirmLabel="Turn off"
        tone="danger"
        pending={disableMutation.isPending}
        onConfirm={() => disableMutation.mutateAsync()}
        testId={`integration-card-disable-confirm-${addon.id}`}
      />

      {showAddDrawer && (
        <IntegrationAddDrawer
          addon={addon}
          defaultScope={scope}
          initialConfig={effective?.config ?? {}}
          mode={state.kind === "enabled-here" ? "configure" : "add"}
          // The card is mounted on a scope-specific page (project or
          // workspace add-ons). Lock the scope picker to that calling
          // scope so the drawer doesn't show every project/workspace
          // tenant-wide.
          lockedScope={scope}
          onClose={() => setShowAddDrawer(false)}
          onEnabled={() => {
            setShowAddDrawer(false)
            onMutated?.()
          }}
        />
      )}

      {showOverrideDrawer && scope.kind === "project" && (
        <IntegrationOverrideDrawer
          addon={addon}
          workspaceId={projectQuery.data?.workspace_id ?? ""}
          projectId={scope.id}
          effective={effective}
          onClose={() => setShowOverrideDrawer(false)}
          onSaved={() => {
            setShowOverrideDrawer(false)
            onMutated?.()
          }}
          onReverted={() => {
            setShowOverrideDrawer(false)
            onMutated?.()
          }}
        />
      )}
    </>
  )
}
