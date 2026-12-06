"use client"

/**
 * Get-started checklist (UX overhaul W3-T1, item 4).
 *
 * A dismissible, per-workspace setup checklist that sits at the top of the
 * workspace Home while incomplete and is the body of `/onboarding`. Steps
 * are derived per project kind from existing queries only (no new
 * backend):
 *
 *   SDK (`kind = "agent"`):   create key → first call → first block →
 *                             write a policy → invite a teammate
 *   Endpoint:                 enroll → heartbeat → observed commands →
 *                             allow/deny → enforce
 *   Cluster (`infra`) / no project: create project → first call → policy
 *                             → invite
 *
 * State inference:
 *   - projects          `api.projects.list`            (`["projects", ws]`)
 *   - plane/outcome     `api.events.list` facets       (30-day window)
 *   - keys / policies   `api.projectKeys.list` / `api.policies.list`
 *   - devices           `api.devices.list({workspace_id, project_id})`
 *   - members           the `Workspace` record's `member_count`
 *
 * The "Create your first project" step only links to `/projects/new` for a
 * caller holding `WorkspaceProjectCreate` on the workspace (same gate as
 * the Home "New project" button). Without it the step renders as plain
 * text that says who can do it. While the effective actions load it is
 * plain text with the neutral description, so an owner or admin never sees
 * "Ask a workspace owner or admin" flash before the link appears.
 *
 * Dismissal is per workspace in `localStorage` (wrapped in try/catch so a
 * private window or blocked storage never breaks the render). Visiting
 * `/onboarding` clears the dismissal, which is how a skipped flow is
 * resumed.
 */

import { useCallback, useMemo, useSyncExternalStore, type ReactNode } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import {
  Check,
  Circle,
  ListChecks,
  X,
  type LucideIcon,
} from "lucide-react"

import { api } from "@/lib/api"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import type { Project, Workspace } from "@/lib/types"
import { PLANE_ICONS } from "@/lib/entity-icons"
import { Button } from "@/components/ui/button"
import { Progress } from "@/components/ui/progress"
import { cn } from "@/lib/utils"

const DISMISS_KEY_PREFIX = "lupid.getstarted.dismissed."
const INFER_WINDOW_MS = 30 * 24 * 60 * 60 * 1000
const STALE_MS = 30_000

// ─── Dismissal persistence (localStorage, guarded) ──────────────────────────

export function isChecklistDismissed(workspaceId: string): boolean {
  try {
    if (typeof window === "undefined") return false
    return window.localStorage.getItem(DISMISS_KEY_PREFIX + workspaceId) === "1"
  } catch {
    return false
  }
}

const listeners = new Set<() => void>()

function notify(): void {
  for (const l of listeners) l()
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  if (typeof window !== "undefined") window.addEventListener("storage", listener)
  return () => {
    listeners.delete(listener)
    if (typeof window !== "undefined") window.removeEventListener("storage", listener)
  }
}

export function setChecklistDismissed(workspaceId: string, dismissed: boolean): void {
  try {
    if (typeof window === "undefined") return
    if (dismissed) {
      window.localStorage.setItem(DISMISS_KEY_PREFIX + workspaceId, "1")
    } else {
      window.localStorage.removeItem(DISMISS_KEY_PREFIX + workspaceId)
    }
  } catch {
    // Storage unavailable — the checklist simply shows again next visit.
  }
  notify()
}

/**
 * Hydration-safe read of the dismissed flag plus a setter. The server
 * snapshot is always `false`, so SSR and the first client render agree.
 */
export function useChecklistDismissed(workspaceId: string) {
  const dismissed = useSyncExternalStore(
    subscribe,
    () => isChecklistDismissed(workspaceId),
    () => false,
  )
  const setDismissed = useCallback(
    (next: boolean) => setChecklistDismissed(workspaceId, next),
    [workspaceId],
  )
  return { dismissed, setDismissed }
}

// ─── Step model ─────────────────────────────────────────────────────────────

export type ChecklistKind = "sdk" | "endpoint" | "infra" | "none"

export interface ChecklistStep {
  id: string
  label: string
  description: string
  /** `null` = the caller can't act on this step (rendered as text, not a link). */
  href: string | null
  done: boolean
}

export interface GetStartedProgress {
  loading: boolean
  kind: ChecklistKind
  project: Project | null
  steps: ChecklistStep[]
  doneCount: number
  complete: boolean
}

interface InferenceSignals {
  sdkEvents: number
  endpointEvents: number
  deniedEvents: number
  keys: number
  policies: number
  devices: number
  heartbeats: number
  enforcing: boolean
}

const EMPTY_SIGNALS: InferenceSignals = {
  sdkEvents: 0,
  endpointEvents: 0,
  deniedEvents: 0,
  keys: 0,
  policies: 0,
  devices: 0,
  heartbeats: 0,
  enforcing: false,
}

function kindOf(project: Project | null): ChecklistKind {
  if (!project) return "none"
  const k = project.kind ?? "agent"
  if (k === "endpoint") return "endpoint"
  if (k === "infra") return "infra"
  return "sdk"
}

/** The project the checklist follows: the first one with an agent, else the first. */
function pickProject(projects: Project[]): Project | null {
  return projects.find((p) => p.agent_id) ?? projects[0] ?? null
}

function facetCount(
  buckets: ReadonlyArray<{ value: string; count: number }> | null | undefined,
  match: (value: string) => boolean,
): number {
  if (!buckets) return 0
  return buckets.reduce((acc, b) => (match(b.value.toLowerCase()) ? acc + b.count : acc), 0)
}

export function buildSteps(
  kind: ChecklistKind,
  s: InferenceSignals,
  ctx: {
    workspaceId: string
    projectId: string | null
    memberCount: number
    /**
     * Holds `WorkspaceProjectCreate`. `true` = link; `false` = no link and
     * "ask an owner or admin"; `undefined` (still loading) = no link and the
     * neutral description. Never links unless `true` (fail closed).
     */
    canCreateProject?: boolean
  },
): ChecklistStep[] {
  const canCreate = ctx.canCreateProject === true
  const denied = ctx.canCreateProject === false
  const ws = `/workspaces/${ctx.workspaceId}`
  const p = ctx.projectId ? `${ws}/projects/${ctx.projectId}` : null
  const invite: ChecklistStep = {
    id: "invite",
    label: "Invite a teammate",
    description: "Add a second operator so approvals and reviews don't wait on you.",
    href: `${ws}/members`,
    done: ctx.memberCount > 1,
  }
  const createProject: ChecklistStep = {
    id: "project",
    label: "Create your first project",
    description: denied
      ? "A project holds one agent, its policy and its activity. Ask a workspace owner or admin to create one."
      : "A project holds one agent, its policy and its activity.",
    href: canCreate ? `${ws}/projects/new` : null,
    done: ctx.projectId !== null,
  }

  if (kind === "none" || !p) {
    return [
      createProject,
      { id: "call", label: "See the first call", description: "Traffic from your agent shows up under Activity.", href: `${ws}/audit`, done: false },
      { id: "policy", label: "Write a policy", description: "Decide what the agent may and may not do.", href: canCreate ? `${ws}/projects/new` : null, done: false },
      invite,
    ]
  }

  if (kind === "endpoint") {
    return [
      { id: "enroll", label: "Enroll a device", description: "Install the Lupid CLI and enroll the first laptop or VM.", href: `${p}/devices`, done: s.devices > 0 },
      { id: "heartbeat", label: "Receive the first heartbeat", description: "The device checks in once the engine is running.", href: `${p}/devices`, done: s.heartbeats > 0 },
      { id: "commands", label: "See observed commands", description: "Shell and LLM activity from the device appears under Activity.", href: `${p}/audit`, done: s.endpointEvents > 0 },
      { id: "policy", label: "Allow or deny a command", description: "Write the first rule so the engine has something to enforce.", href: `${p}/policies`, done: s.policies > 0 || s.deniedEvents > 0 },
      { id: "enforce", label: "Switch to enforce", description: "Observe mode records what would be blocked; enforce mode blocks it.", href: p, done: s.enforcing },
    ]
  }

  if (kind === "sdk") {
    return [
      { id: "key", label: "Create an API key", description: "The Lupid SDK authenticates with a project key.", href: `${p}/api-keys`, done: s.keys > 0 },
      { id: "call", label: "Make the first call", description: "Run your agent once; the call shows up under Activity.", href: `${p}/audit`, done: s.sdkEvents > 0 },
      { id: "block", label: "See the first block", description: "A denied call proves the policy is enforced end to end.", href: `${p}/audit?outcome=denied`, done: s.deniedEvents > 0 },
      { id: "policy", label: "Write a policy", description: "Decide which tools, models and data the agent may use.", href: `${p}/policies`, done: s.policies > 0 },
      invite,
    ]
  }

  // Cluster projects: a generic path until cluster onboarding ships.
  return [
    createProject,
    { id: "call", label: "See the first call", description: "Traffic from the cluster agent appears under Activity.", href: `${p}/audit`, done: s.sdkEvents + s.endpointEvents > 0 },
    { id: "policy", label: "Write a policy", description: "Decide what the agent may and may not do.", href: `${p}/policies`, done: s.policies > 0 },
    invite,
  ]
}

// ─── Inference hook ─────────────────────────────────────────────────────────

export function useGetStartedProgress(
  workspaceId: string,
  options: { memberCount?: number; enabled?: boolean; canCreateProject?: boolean } = {},
): GetStartedProgress {
  // `canCreateProject` stays `undefined` while the caller's actions load.
  const { memberCount = 0, enabled = true, canCreateProject } = options

  const projectsQ = useQuery({
    queryKey: ["projects", workspaceId],
    queryFn: () => api.projects.list(workspaceId),
    enabled,
    staleTime: STALE_MS,
  })
  const projects = useMemo(() => projectsQ.data?.projects ?? [], [projectsQ.data])
  const project = useMemo(() => pickProject(projects), [projects])
  const kind = kindOf(project)
  const projectId = project?.project_id ?? null

  const signalsQ = useQuery({
    queryKey: ["get-started-signals", workspaceId, projectId, kind],
    enabled: enabled && projectId !== null,
    staleTime: STALE_MS,
    retry: false,
    queryFn: async (): Promise<InferenceSignals> => {
      if (!projectId) return EMPTY_SIGNALS
      const from = new Date(Date.now() - INFER_WINDOW_MS).toISOString()
      const params = new URLSearchParams({ from, limit: "1", facets: "true" })
      const [page, keys, policies, devices] = await Promise.all([
        api.events.list({ kind: "workspace", workspaceId }, params).catch(() => null),
        kind === "sdk"
          ? api.projectKeys.list(workspaceId, projectId).catch(() => null)
          : Promise.resolve(null),
        api.policies.list(workspaceId, projectId).catch(() => null),
        kind === "endpoint"
          ? api.devices.list({ workspace_id: workspaceId, project_id: projectId }).catch(() => null)
          : Promise.resolve(null),
      ])
      const deviceRows = devices?.devices ?? []
      return {
        sdkEvents: facetCount(page?.facets?.plane, (v) => v === "sdk" || v === "proxy"),
        endpointEvents: facetCount(page?.facets?.plane, (v) => v === "endpoint"),
        deniedEvents: facetCount(page?.facets?.outcome, (v) =>
          ["denied", "deny", "blocked"].some((x) => v.includes(x)),
        ),
        keys: keys?.keys?.length ?? 0,
        policies: policies?.total ?? policies?.policies?.length ?? 0,
        devices: devices?.total ?? deviceRows.length,
        heartbeats: deviceRows.filter((d) => !!d.last_heartbeat_at).length,
        enforcing: deviceRows.some((d) => d.enforcement?.governance_posture === "enforce"),
      }
    },
  })

  return useMemo(() => {
    const steps = buildSteps(kind, signalsQ.data ?? EMPTY_SIGNALS, {
      workspaceId,
      projectId,
      memberCount,
      canCreateProject,
    })
    const doneCount = steps.filter((s) => s.done).length
    const loading = projectsQ.isLoading || (projectId !== null && signalsQ.isLoading)
    return {
      loading,
      kind,
      project,
      steps,
      doneCount,
      complete: !loading && steps.length > 0 && doneCount === steps.length,
    }
  }, [kind, signalsQ.data, signalsQ.isLoading, projectsQ.isLoading, workspaceId, projectId, memberCount, canCreateProject, project])
}

// ─── Component ──────────────────────────────────────────────────────────────

const KIND_META: Record<ChecklistKind, { title: string; icon: LucideIcon }> = {
  sdk: { title: "Get started with your SDK agent", icon: PLANE_ICONS.sdk },
  endpoint: { title: "Get started with your endpoint project", icon: PLANE_ICONS.endpoint },
  infra: { title: "Get started with your cluster project", icon: PLANE_ICONS.infra },
  none: { title: "Get started", icon: ListChecks },
}

export interface GetStartedChecklistProps {
  workspace: Pick<Workspace, "workspace_id" | "member_count" | "name">
  /** Show the dismiss control and honour the stored dismissal. Default true. */
  dismissible?: boolean
  /** Render nothing once every step is done. Default true. */
  hideWhenComplete?: boolean
  testId?: string
  className?: string
}

export function GetStartedChecklist({
  workspace,
  dismissible = true,
  hideWhenComplete = true,
  testId = "get-started-checklist",
  className,
}: GetStartedChecklistProps) {
  const workspaceId = workspace.workspace_id
  const { dismissed, setDismissed } = useChecklistDismissed(workspaceId)
  const { actions } = useEffectiveActions({ kind: "workspace", id: workspaceId })
  const progress = useGetStartedProgress(workspaceId, {
    memberCount: workspace.member_count,
    enabled: !(dismissible && dismissed),
    // `undefined` while the effective actions load → neutral, unlinked step.
    canCreateProject: actions === undefined ? undefined : actions.has("WorkspaceProjectCreate"),
  })

  if (dismissible && dismissed) return null
  if (progress.loading) return null
  if (hideWhenComplete && progress.complete) return null

  const meta = KIND_META[progress.kind]
  const Icon = meta.icon
  const total = progress.steps.length
  const pct = total === 0 ? 0 : Math.round((progress.doneCount / total) * 100)
  const next = progress.steps.find((s) => !s.done)

  return (
    <section
      data-testid={testId}
      data-kind={progress.kind}
      aria-labelledby={`${testId}-title`}
      className={cn(
        "flex flex-col gap-4 rounded-lg border border-border bg-card p-4 shadow-card",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <span
            aria-hidden
            className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-surface-2 text-fg-secondary"
          >
            <Icon className="size-5" strokeWidth={1.75} />
          </span>
          <div className="min-w-0 space-y-0.5">
            <h2 id={`${testId}-title`} className="text-subhead font-semibold text-foreground">
              {meta.title}
            </h2>
            <p className="text-meta text-fg-secondary">
              {progress.doneCount} of {total} done
              {next ? ` · Next: ${next.label}` : ""}
            </p>
          </div>
        </div>
        {dismissible && (
          <Button
            variant="ghost"
            size="icon"
            aria-label="Dismiss checklist"
            data-testid={`${testId}-dismiss`}
            onClick={() => setDismissed(true)}
          >
            <X aria-hidden />
          </Button>
        )}
      </div>

      <Progress
        value={pct}
        aria-label={`${progress.doneCount} of ${total} steps done`}
        data-testid={`${testId}-progress`}
      />

      <ol className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-5" data-testid={`${testId}-steps`}>
        {progress.steps.map((step, i) => (
          <li key={step.id}>
            <StepShell
              step={step}
              testId={`${testId}-step-${step.id}`}
              current={!step.done && step === next}
            >
              <span
                aria-hidden
                className={cn(
                  "mt-0.5 inline-flex size-5 shrink-0 items-center justify-center rounded-full",
                  step.done
                    ? "bg-[var(--status-ok-bg)] text-[var(--status-ok-fg)]"
                    : "border border-border text-fg-tertiary",
                )}
              >
                {step.done ? <Check className="size-3" strokeWidth={2.5} /> : <Circle className="size-2" />}
              </span>
              <span className="min-w-0 space-y-0.5">
                <span className="sr-only">Step {i + 1}{step.done ? ", done" : ""}: </span>
                <span
                  className={cn(
                    "block text-body font-medium",
                    step.done ? "text-fg-secondary line-through decoration-fg-tertiary" : "text-foreground",
                  )}
                >
                  {step.label}
                </span>
                <span className="block text-meta text-fg-tertiary">{step.description}</span>
              </span>
            </StepShell>
          </li>
        ))}
      </ol>
    </section>
  )
}

/** A step row: a link when the caller can act on it, plain text otherwise. */
function StepShell({
  step,
  testId,
  current,
  children,
}: {
  step: ChecklistStep
  testId: string
  current: boolean
  children: ReactNode
}) {
  const className = cn(
    "flex h-full items-start gap-2.5 rounded-md border px-3 py-2.5 transition-colors",
    step.done
      ? "border-transparent bg-surface-2 text-fg-secondary"
      : "border-border bg-background",
    step.href !== null && "outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
    step.href !== null && !step.done && "hover:bg-surface-2",
    current && "border-primary/50",
  )
  const common = {
    "data-testid": testId,
    "data-done": step.done ? "true" : "false",
    "aria-current": current ? ("step" as const) : undefined,
    className,
  }
  if (step.href === null) {
    return (
      <div {...common} aria-disabled="true">
        {children}
      </div>
    )
  }
  return (
    <Link href={step.href} {...common}>
      {children}
    </Link>
  )
}
