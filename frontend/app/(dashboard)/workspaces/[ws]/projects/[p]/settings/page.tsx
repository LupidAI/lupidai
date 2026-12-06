"use client"

/**
 * Project settings page (UX-54, W5-T7; W5P-T2 polish).
 *
 * Layout: PageHeader, then an in-page anchor sub-nav beside the sections
 *   General · Approvals · Add-ons (→ the project's add-on marketplace) ·
 *   Danger zone
 * Each section is a SectionCard. The sub-nav highlights the section in view
 * (IntersectionObserver). CI push access has ONE home — the Settings
 * sub-tab (`lib/nav/config.ts`) → push-principals; the Approvals card only
 * carries a one-line pointer to it.
 *
 * General renders name / slug / project type / archetype / data classes,
 * plus inline-edit controls for `name` / `slug` / `description` routed
 * through the PATCH handler which returns a `ProposalOutcome` envelope. The
 * toast carries a `View` action that deep-links to the just-created
 * revision. The project type (Endpoint / SDK / Infra) is fixed at creation;
 * the archetype is shown only for SDK / Infra projects (the backend rejects
 * an archetype on endpoint projects and stores a placeholder "custom").
 * Approvals exposes the project's `approval_threshold_role` (Owner / Admin)
 * for cascade governance.
 *
 * Danger zone (Principle 9): Suspend / Resume of the project's agent (the
 * same `useProjectSuspendAction` the project home ⋯ menu uses) and Archive
 * (soft delete — `DELETE /workspaces/:ws/projects/:p`, purged after 30
 * days), both behind ConfirmActionDialog. Unavailable actions render
 * disabled with the reason (Principle 10).
 *
 * Editability mirrors the backend gate: `PATCH /workspaces/:ws/projects/:p`
 * requires `ProjectSettingsWrite` (Project admin and up), so name / slug /
 * description are editable with that action. The approval policy stays
 * Owner-only in the UI (derive the effective role at the project scope from
 * `useEffectiveActions` and gate on the `*Owner` PascalCase suffix — there
 * is no `ProjectOwner`, so this matches `WorkspaceOwner` / `TenantOwner`
 * cascading down). The header subtitle says which of the two applies to the
 * viewer.
 */

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import {
  Archive,
  ArrowRight,
  Check,
  Pencil,
  ShieldOff,
  TriangleAlert,
  X,
} from "lucide-react"

import { api } from "@/lib/api"
import type { Agent, Project, ProjectKind } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { sentenceCase } from "@/lib/humanize"
import { endpointAgentRole } from "@/components/agent/endpoint-agent-identity"
import { useProjectSuspendAction } from "@/components/project/project-suspend-action"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"

type ApprovalThresholdRole = "Owner" | "Admin"

/** Editable fields surfaced by the PATCH body. */
type EditableField = "name" | "slug" | "description"

/**
 * Discriminated-union response from the PATCH handler. Mirrors the shape
 * `edit-agent-sheet.tsx` uses. Legacy variants of the route (and any
 * non-revision passthroughs) return a raw `Project`; callers narrow on the
 * presence of `outcome`.
 */
type ProposalOutcome =
  | { outcome: "applied_live"; revision_id: string }
  | { outcome: "queued_awaiting_approval"; revision_id: string }

function isProposalOutcome(res: ProposalOutcome | Project): res is ProposalOutcome {
  return typeof (res as { outcome?: unknown }).outcome === "string"
}

/**
 * `approval_threshold_role` is not yet part of `lib/types.ts`'s `Project`
 * interface (the field exists server-side; the type augmentation is a
 * separate ticket). Read defensively from the project payload until the
 * type catches up, then narrow to the two-value enum.
 */
function readThreshold(project: Project): ApprovalThresholdRole {
  const raw = (project as unknown as { approval_threshold_role?: unknown })
    .approval_threshold_role
  return raw === "Admin" ? "Admin" : "Owner"
}

/**
 * The `projects` table has no `description` column today (see the apply
 * step in `routes/projects.rs`). The value round-trips through the
 * revision's `diff_payload`. We surface whatever the project bundle
 * exposes (may be `undefined`) so the input renders cleanly when nothing
 * has been set.
 */
function readDescription(project: Project): string {
  const raw = (project as unknown as { description?: unknown }).description
  return typeof raw === "string" ? raw : ""
}

/** Field label: sans, sentence case (Principle 2 — no mono eyebrows). */
const FIELD_LABEL_CLASS = "text-meta font-medium text-fg-secondary"

/** One entry of the in-page sub-nav. `href` starting with `#` is an anchor. */
interface SubNavItem {
  id: string
  label: string
  href: string
  external?: boolean
  destructive?: boolean
}

/**
 * Project type, as the new-project wizard names it ("What are you
 * governing?"). Chosen at creation; the backend rejects any change
 * (`project_kind_locked`).
 */
const PROJECT_KIND_COPY: Record<ProjectKind, { label: string; tagline: string }> = {
  endpoint: { label: "Endpoint", tagline: "AI tools on laptops and VMs" },
  agent: { label: "SDK", tagline: "Your own app" },
  infra: { label: "Infra", tagline: "Agents on your cluster" },
}

/** In-page anchor sections, top to bottom (the sub-nav highlights these). */
const ANCHOR_SECTIONS = ["general", "approvals", "danger-zone"] as const
type AnchorSection = (typeof ANCHOR_SECTIONS)[number]

/** How long a sub-nav click wins over scroll-driven updates (the jump/smooth scroll it starts). */
const CLICK_PIN_MS = 1000

/**
 * Which anchor section is in view: the first section (in page order) that
 * crosses a band across the upper part of the viewport (IntersectionObserver).
 * Once the page's scroll container reaches the bottom, the last section wins
 * — on a short page the final sections can never reach the band, so without
 * this the highlight would stay on "General" all the way down. Keeps the last
 * value while no section is in the band (e.g. mid-gap). A sub-nav click sets
 * it directly and pins it briefly, so the scroll the click starts (which may
 * bottom out before the chosen section reaches the top) doesn't override the
 * choice. No-op where IntersectionObserver is unavailable (jsdom, old
 * browsers) — the first section stays active.
 */
function useActiveSection(): [AnchorSection, (id: AnchorSection) => void] {
  const [active, setActive] = useState<AnchorSection>(ANCHOR_SECTIONS[0])
  const pinnedUntil = useRef(0)
  useEffect(() => {
    if (typeof window === "undefined" || typeof IntersectionObserver === "undefined") return
    const inBand = new Set<string>()
    let atBottom = false
    const update = () => {
      if (Date.now() < pinnedUntil.current) return
      if (atBottom) {
        setActive(ANCHOR_SECTIONS[ANCHOR_SECTIONS.length - 1])
        return
      }
      const first = ANCHOR_SECTIONS.find((id) => inBand.has(id))
      if (first) setActive(first)
    }
    const observer = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) inBand.add(e.target.id)
          else inBand.delete(e.target.id)
        }
        update()
      },
      // Below the sticky top bar, down to 40% of the viewport height.
      { rootMargin: "-64px 0px -60% 0px", threshold: 0 },
    )
    for (const id of ANCHOR_SECTIONS) {
      const el = document.getElementById(id)
      if (el) observer.observe(el)
    }
    // The dashboard scrolls inside <main>, not the window; scroll events
    // don't bubble, so listen in the capture phase and only react to the
    // container that holds these sections.
    const onScroll = (e: Event) => {
      const target = e.target instanceof Element ? e.target : document.scrollingElement
      const first = document.getElementById(ANCHOR_SECTIONS[0])
      if (!target || !first || !target.contains(first)) return
      atBottom =
        target.scrollTop > 0 &&
        target.scrollTop + target.clientHeight >= target.scrollHeight - 4
      update()
    }
    document.addEventListener("scroll", onScroll, { capture: true, passive: true })
    return () => {
      observer.disconnect()
      document.removeEventListener("scroll", onScroll, { capture: true })
    }
  }, [])
  const choose = useCallback((id: AnchorSection) => {
    pinnedUntil.current = Date.now() + CLICK_PIN_MS
    setActive(id)
  }, [])
  return [active, choose]
}

function isAnchorSection(id: string): id is AnchorSection {
  return (ANCHOR_SECTIONS as readonly string[]).includes(id)
}

export default function ProjectSettingsPage() {
  const { project } = useProjectContext()
  const agentId = project.agent_id
  const queryClient = useQueryClient()
  const router = useRouter()
  const base = `/workspaces/${project.workspace_id}/projects/${project.project_id}`

  // Same key the agent page / project home use, so suspend/activate
  // invalidation (`["agents", ws, p]` prefix) refreshes the Danger zone.
  const agentQuery = useQuery<Agent>({
    queryKey: ["agents", project.workspace_id, project.project_id, agentId],
    queryFn: () => api.agents.get(project.workspace_id, project.project_id, agentId as string),
    enabled: agentId !== null && agentId !== undefined,
    staleTime: 30_000,
  })
  const agent = agentQuery.data

  const dataClasses = agent?.data_classes ?? []

  // Effective-role check at the project scope. Matches the Owner-gate
  // pattern in `revisions/[id]/page.tsx` — role is the backend's
  // PascalCase string (`WorkspaceOwner`, `TenantOwner`), and an "Owner
  // at the project scope" today is always a cascaded workspace/tenant
  // Owner because project membership tops out at ProjectAdmin.
  const effective = useEffectiveActions({
    kind: "project",
    id: project.project_id,
  })
  const isOwner = !!effective.role && /Owner$/.test(effective.role)
  const canWriteSettings = effective.actions?.has("ProjectSettingsWrite") ?? false
  // Name / slug / description: the backend's PATCH gate (ProjectSettingsWrite).
  const canEditFields = canWriteSettings
  const permissionsLoaded = effective.actions !== undefined

  // Subtitle that tells THIS viewer what they can change (W5P-T2): the old
  // "Only owners can edit" was wrong for a Project admin, who can edit the
  // name, slug and description but not the approval policy.
  const headerDescription = !permissionsLoaded || isOwner
    ? "Changes here create a revision that may need approval."
    : canWriteSettings
      ? "Changes here create a revision that may need approval. Only owners can change the approval policy."
      : "You can view these settings. Changing them needs the Project admin or Owner role."

  const kind: ProjectKind = project.kind ?? "agent"
  const kindCopy = PROJECT_KIND_COPY[kind]
  // The archetype is an SDK / Infra creation preset. Endpoint projects can't
  // carry one (the backend stores a placeholder "custom"), so showing
  // "Custom" there would describe a choice nobody made.
  const showArchetype = kind !== "endpoint"

  const [activeSection, setActiveSection] = useActiveSection()

  // Archive is a workspace-scope action (`WorkspaceProjectDelete`).
  const workspaceEffective = useEffectiveActions({
    kind: "workspace",
    id: project.workspace_id,
  })
  const canArchive = workspaceEffective.actions?.has("WorkspaceProjectDelete") ?? false

  const currentThreshold = readThreshold(project)
  const currentDescription = readDescription(project)

  // ── Inline-edit state ────────────────────────────────────────────────
  // One field is editable at a time; cancelling restores from `project`.
  const [editingField, setEditingField] = useState<EditableField | null>(null)
  const [draftValue, setDraftValue] = useState("")

  const beginEdit = (field: EditableField) => {
    setEditingField(field)
    setDraftValue(
      field === "name"
        ? project.name
        : field === "slug"
          ? project.slug
          : currentDescription,
    )
  }

  const cancelEdit = () => {
    setEditingField(null)
    setDraftValue("")
  }

  const fieldUpdate = useMutation<
    ProposalOutcome | Project,
    Error,
    { field: EditableField; value: string }
  >({
    mutationFn: ({ field, value }) =>
      api.projects.update(project.workspace_id, project.project_id, {
        [field]: value,
      }) as Promise<ProposalOutcome | Project>,
    onSuccess: (res) => {
      // Legacy shape — treat as applied-live for back-compat.
      if (!isProposalOutcome(res)) {
        toast.success("Saved")
        queryClient.invalidateQueries({ queryKey: ["projects"] })
        queryClient.invalidateQueries({
          queryKey: ["project", project.workspace_id, project.project_id],
        })
        cancelEdit()
        return
      }

      const shortId = res.revision_id.slice(0, 7)
      const revisionHref = `${base}/revisions/${res.revision_id}`
      const viewAction = {
        label: "View",
        onClick: () => {
          router.push(revisionHref)
        },
      }

      if (res.outcome === "applied_live") {
        toast.success(`Saved · Revision #${shortId}`, { action: viewAction })
        queryClient.invalidateQueries({ queryKey: ["projects"] })
        queryClient.invalidateQueries({
          queryKey: ["project", project.workspace_id, project.project_id],
        })
      } else {
        // queued — DO NOT invalidate the project query: the value
        // hasn't applied yet, and refetching would just re-render the
        // pre-change state and confuse the operator.
        toast.info(`Submitted for approval · Revision #${shortId}`, {
          action: viewAction,
        })
      }
      cancelEdit()
    },
    onError: (err) => {
      toast.error(err.message || "Failed to save")
    },
  })

  const submitField = (field: EditableField) => {
    const next = draftValue.trim()
    const current =
      field === "name"
        ? project.name
        : field === "slug"
          ? project.slug
          : currentDescription
    if (next === current) {
      cancelEdit()
      return
    }
    if (field !== "description" && next.length === 0) {
      toast.error(`${field === "name" ? "Name" : "Slug"} cannot be empty`)
      return
    }
    fieldUpdate.mutate({ field, value: next })
  }

  const updateThresholdM = useMutation<
    ProposalOutcome | Project,
    Error,
    ApprovalThresholdRole
  >({
    mutationFn: (next) =>
      api.projects.update(project.workspace_id, project.project_id, {
        approval_threshold_role: next,
      }) as Promise<ProposalOutcome | Project>,
    onSuccess: () => {
      toast.success("Approval policy updated")
      // Invalidate the project bundle so the layout / context re-reads
      // the new threshold. The project-detail query key shape varies
      // across pages; a coarse `projects` invalidate is the safe minimum.
      queryClient.invalidateQueries({ queryKey: ["projects"] })
      queryClient.invalidateQueries({
        queryKey: ["project", project.workspace_id, project.project_id],
      })
    },
    onError: (err) => {
      toast.error(err.message || "Failed to update approval policy")
    },
  })

  const onThresholdChange = (value: string | null) => {
    if (value !== "Owner" && value !== "Admin") return
    if (value === currentThreshold) return
    updateThresholdM.mutate(value)
  }

  // ── Danger zone ──────────────────────────────────────────────────────
  const suspendAction = useProjectSuspendAction({
    workspaceId: project.workspace_id,
    project,
    agent,
  })
  const suspendItem = suspendAction.overflowActions[0]
  const agentRole = endpointAgentRole(project.kind, agent?.framework)
  const suspendUnavailableReason: string | null = suspendItem
    ? null
    : !agentId
      ? "This project has no agent to suspend."
      : effective.actions !== undefined && !canWriteSettings
        ? "Needs permission to change project settings. Ask a project admin or owner."
        : agentRole === "device"
          ? "Devices are suspended one at a time from the Devices page."
          : agent?.status === "quarantined"
            ? "The agent is quarantined. Release it from the Agent page first."
            : agent?.status === "decommissioned"
              ? "The agent is decommissioned."
              : "Loading the agent's status…"

  // The backend's soft delete does NOT suspend the agent (its key keeps
  // working for audit ingest), so say so wherever archiving is offered.
  const archiveAgentNote =
    agentRole === "device"
      ? "Archiving doesn't suspend this project's devices. Suspend them from the Devices page first if they must stop."
      : "Archiving doesn't suspend the agent. Suspend it first if it must stop."

  const [archiveOpen, setArchiveOpen] = useState(false)
  const archiveM = useMutation<void, Error>({
    mutationFn: () => api.projects.delete(project.workspace_id, project.project_id),
    onSuccess: () => {
      toast.success(`${project.name} archived`)
      queryClient.invalidateQueries({ queryKey: ["projects"] })
      router.push(`/workspaces/${project.workspace_id}`)
    },
    onError: (err) => {
      toast.error(err.message || "Failed to archive project")
    },
  })

  // ── Edit-button renderer (shared, Owner-gated with disabled tooltip) ──
  const renderEditButton = (field: EditableField, testid: string) => {
    if (editingField === field) return null
    const btn = (
      <Button
        type="button"
        variant="ghost"
        size="sm"
        disabled={!canEditFields}
        onClick={() => canEditFields && beginEdit(field)}
        data-testid={testid}
        className="h-7 gap-1.5 px-2 text-meta text-fg-secondary hover:text-foreground"
      >
        <Pencil className="h-3 w-3" />
        Edit
      </Button>
    )
    if (canEditFields) return btn
    return (
      <TooltipProvider>
        <Tooltip>
          {/* span wrapper — disabled buttons don't fire pointer events. */}
          <TooltipTrigger render={<span className="inline-flex" />}>
            {btn}
          </TooltipTrigger>
          <TooltipContent>Needs the Project admin or Owner role</TooltipContent>
        </Tooltip>
      </TooltipProvider>
    )
  }

  const renderInlineActions = (field: EditableField, testidPrefix: string) => (
    <div className="flex items-center gap-1.5">
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={cancelEdit}
        disabled={fieldUpdate.isPending}
        data-testid={`${testidPrefix}-cancel`}
        className="h-7 gap-1.5 px-2"
      >
        <X className="h-3 w-3" />
        Cancel
      </Button>
      <Button
        type="button"
        size="sm"
        onClick={() => submitField(field)}
        disabled={fieldUpdate.isPending}
        data-testid={`${testidPrefix}-save`}
        className="h-7 gap-1.5 px-2"
      >
        <Check className="h-3 w-3" />
        Save
      </Button>
    </div>
  )

  const addonsHref = `${base}/integrations`
  const pushPrincipalsHref = `${base}/settings/push-principals`

  // CI push access is not listed here: its one home is the Settings sub-tab
  // above the page (nav config), so a second arrow link would duplicate it.
  const subNav: SubNavItem[] = [
    { id: "general", label: "General", href: "#general" },
    { id: "approvals", label: "Approvals", href: "#approvals" },
    { id: "addons", label: "Add-ons", href: addonsHref, external: true },
    { id: "danger-zone", label: "Danger zone", href: "#danger-zone", destructive: true },
  ]

  return (
    <section
      className="flex flex-col gap-6"
      data-testid={`project-settings-${project.slug}`}
    >
      <PageHeader
        icon={ENTITY_ICONS.settings}
        title="Settings"
        description={headerDescription}
        testId="project-settings-header"
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[11rem_minmax(0,1fr)]">
        {/* In-page sub-nav: anchors for sections on this page, plain links
            (with an arrow) for the related pages that live elsewhere. */}
        <nav
          aria-label="Settings sections"
          data-testid="project-settings-subnav"
          className="lg:sticky lg:top-16 lg:self-start"
        >
          <ul className="flex flex-wrap gap-1 lg:flex-col">
            {subNav.map((item) => {
              const isActive = !item.external && item.id === activeSection
              return (
              <li key={item.id}>
                <Link
                  href={item.href}
                  data-testid={`project-settings-subnav-${item.id}`}
                  data-active={isActive ? "true" : undefined}
                  aria-current={isActive ? "location" : undefined}
                  onClick={() => {
                    if (isAnchorSection(item.id)) setActiveSection(item.id)
                  }}
                  className={
                    "relative flex items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-body transition-colors hover:bg-muted " +
                    (isActive ? "bg-muted font-medium " : "") +
                    (item.destructive
                      ? "text-destructive"
                      : isActive
                        ? "text-foreground"
                        : "text-fg-secondary hover:text-foreground")
                  }
                >
                  {isActive && (
                    <span
                      aria-hidden
                      className={
                        "absolute inset-y-1.5 left-0 w-0.5 rounded-full " +
                        (item.destructive ? "bg-destructive" : "bg-primary")
                      }
                    />
                  )}
                  <span>{item.label}</span>
                  {item.external && (
                    <ArrowRight className="size-3.5 text-fg-tertiary" aria-hidden />
                  )}
                </Link>
              </li>
              )
            })}
          </ul>
        </nav>

        <div className="flex min-w-0 flex-col gap-6">
          {/* ── General ───────────────────────────────────────────────── */}
          <section id="general" className="scroll-mt-20" aria-label="General">
            <SectionCard
              title="General"
              icon={ENTITY_ICONS.project}
              testId="project-settings-general"
            >
              <dl className="grid grid-cols-1 gap-5 sm:grid-cols-2">
                {/* Name */}
                <div className="flex flex-col gap-1">
                  <dt className={`flex items-center justify-between ${FIELD_LABEL_CLASS}`}>
                    <span>Name</span>
                    {renderEditButton("name", "project-settings-name-edit")}
                  </dt>
                  <dd
                    className="text-body text-foreground"
                    data-testid="project-settings-name"
                  >
                    {editingField === "name" ? (
                      <div className="flex flex-col gap-1.5">
                        <Input
                          value={draftValue}
                          onChange={(e) => setDraftValue(e.target.value)}
                          autoFocus
                          disabled={fieldUpdate.isPending}
                          data-testid="project-settings-name-input"
                          aria-label="Project name"
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              e.preventDefault()
                              submitField("name")
                            } else if (e.key === "Escape") {
                              e.preventDefault()
                              cancelEdit()
                            }
                          }}
                        />
                        {renderInlineActions("name", "project-settings-name")}
                      </div>
                    ) : (
                      project.name
                    )}
                  </dd>
                </div>

                {/* Slug — a literal URL segment, so monospace. */}
                <div className="flex flex-col gap-1">
                  <dt className={`flex items-center justify-between ${FIELD_LABEL_CLASS}`}>
                    <span>Slug</span>
                    {renderEditButton("slug", "project-settings-slug-edit")}
                  </dt>
                  <dd
                    className="text-body font-mono text-fg-secondary"
                    data-testid="project-settings-slug"
                  >
                    {editingField === "slug" ? (
                      <div className="flex flex-col gap-1.5">
                        <Input
                          value={draftValue}
                          onChange={(e) => setDraftValue(e.target.value)}
                          autoFocus
                          disabled={fieldUpdate.isPending}
                          data-testid="project-settings-slug-input"
                          aria-label="Project slug"
                          className="font-mono"
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              e.preventDefault()
                              submitField("slug")
                            } else if (e.key === "Escape") {
                              e.preventDefault()
                              cancelEdit()
                            }
                          }}
                        />
                        <p
                          className="font-sans text-meta text-status-warn-fg"
                          data-testid="project-settings-slug-warning"
                        >
                          Changing the slug will change this project&apos;s URL.
                          Existing bookmarks will break.
                        </p>
                        {renderInlineActions("slug", "project-settings-slug")}
                      </div>
                    ) : (
                      project.slug
                    )}
                  </dd>
                </div>

                {/* Project type (read-only). Picked in the wizard's
                    "What are you governing?" step and locked from then on. */}
                <div className="flex flex-col gap-1">
                  <dt className={FIELD_LABEL_CLASS}>Project type</dt>
                  <dd
                    className="flex flex-wrap items-baseline gap-x-2 text-body text-foreground"
                    data-testid="project-settings-kind"
                  >
                    <span>{kindCopy.label}</span>
                    <span className="text-meta text-fg-tertiary">{kindCopy.tagline}</span>
                  </dd>
                  <p
                    className="text-meta text-fg-tertiary"
                    data-testid="project-settings-kind-hint"
                  >
                    Set at creation. It can&apos;t be changed later.
                    {!showArchetype && (
                      <>
                        {" "}Turn individual features on or off in{" "}
                        <Link
                          href={addonsHref}
                          className="text-primary underline-offset-4 hover:underline"
                          data-testid="project-settings-addons-link"
                        >
                          Add-ons
                        </Link>
                        .
                      </>
                    )}
                  </p>
                </div>

                {/* Archetype (read-only, SDK / Infra only). The creation-step
                    preset bundle picked in the wizard. It has no runtime
                    effect: to change behaviour, turn individual add-ons on
                    or off. */}
                {showArchetype && (
                  <div className="flex flex-col gap-1">
                    <dt className={FIELD_LABEL_CLASS}>Archetype</dt>
                    <dd
                      className="text-body text-foreground"
                      data-testid="project-settings-archetype"
                    >
                      {sentenceCase(project.archetype)}
                    </dd>
                    <p className="text-meta text-fg-tertiary">
                      The preset picked when the project was created. It has no
                      runtime effect; turn individual features on or off in{" "}
                      <Link
                        href={addonsHref}
                        className="text-primary underline-offset-4 hover:underline"
                        data-testid="project-settings-addons-link"
                      >
                        Add-ons
                      </Link>
                      .
                    </p>
                  </div>
                )}

                {/* Data classes (read-only) */}
                <div className="flex flex-col gap-1">
                  <dt className={FIELD_LABEL_CLASS}>Data classes</dt>
                  <dd data-testid="project-settings-data-classes">
                    {agentQuery.isLoading ? (
                      <span className="text-fg-tertiary">—</span>
                    ) : dataClasses.length === 0 ? (
                      <span className="text-meta text-fg-tertiary">None declared</span>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {dataClasses.map((dc) => (
                          <Badge
                            key={dc}
                            variant="outline"
                            data-testid={`project-settings-data-class-${dc}`}
                          >
                            {sentenceCase(dc)}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </dd>
                </div>

                {/* Description (full-width) */}
                <div className="flex flex-col gap-1 sm:col-span-2">
                  <dt className={`flex items-center justify-between ${FIELD_LABEL_CLASS}`}>
                    <span>Description</span>
                    {renderEditButton("description", "project-settings-description-edit")}
                  </dt>
                  <dd
                    className="text-body text-foreground"
                    data-testid="project-settings-description"
                  >
                    {editingField === "description" ? (
                      <div className="flex flex-col gap-1.5">
                        <Textarea
                          value={draftValue}
                          onChange={(e) => setDraftValue(e.target.value)}
                          autoFocus
                          rows={3}
                          disabled={fieldUpdate.isPending}
                          data-testid="project-settings-description-input"
                          aria-label="Project description"
                          onKeyDown={(e) => {
                            // Cmd/Ctrl+Enter submits; Escape cancels. A bare
                            // Enter inserts a newline (standard textarea UX).
                            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                              e.preventDefault()
                              submitField("description")
                            } else if (e.key === "Escape") {
                              e.preventDefault()
                              cancelEdit()
                            }
                          }}
                        />
                        {renderInlineActions("description", "project-settings-description")}
                      </div>
                    ) : currentDescription.length > 0 ? (
                      currentDescription
                    ) : (
                      <span className="text-meta text-fg-tertiary">
                        No description set
                      </span>
                    )}
                  </dd>
                </div>
              </dl>
            </SectionCard>
          </section>

          {/* ── Approvals ─────────────────────────────────────────────────
              Editable for Owners, read-only for everyone else. Backend
              enforces the same gate; this UI merely prevents the obvious
              mistake. */}
          <section id="approvals" className="scroll-mt-20" aria-label="Approvals">
            <SectionCard
              title="Approvals"
              icon={ENTITY_ICONS.change_review}
              description="Who can approve changes to this project on their own."
              testId="project-settings-approval-policy"
            >
              <div className="flex flex-col gap-5">
                <div className="flex max-w-md flex-col gap-1.5">
                  <label
                    htmlFor="project-settings-approval-threshold"
                    className={FIELD_LABEL_CLASS}
                  >
                    Approval policy
                  </label>
                  <Select
                    value={currentThreshold}
                    onValueChange={onThresholdChange}
                    disabled={!isOwner || updateThresholdM.isPending}
                  >
                    <SelectTrigger
                      id="project-settings-approval-threshold"
                      data-testid="project-settings-approval-threshold"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem
                        value="Owner"
                        data-testid="project-settings-approval-threshold-owner"
                      >
                        Owner only (most restrictive, default)
                      </SelectItem>
                      <SelectItem
                        value="Admin"
                        data-testid="project-settings-approval-threshold-admin"
                      >
                        Admin or higher
                      </SelectItem>
                    </SelectContent>
                  </Select>
                  <p className="text-meta text-fg-tertiary">
                    Members with this role or higher can approve changes without
                    a second approver. Everyone else needs approval from this role
                    or higher.
                  </p>
                  {!isOwner && (
                    <p
                      className="text-meta text-fg-secondary"
                      data-testid="project-settings-approval-threshold-readonly-hint"
                    >
                      Read-only — Owner role required
                    </p>
                  )}
                </div>

                <div
                  className="rounded-md border border-border bg-surface-2 px-3 py-2 text-meta text-fg-secondary"
                  data-testid="project-settings-approval-threshold-banner"
                >
                  Changes take effect immediately for new changes; changes
                  already waiting for review keep their original approval rules.
                </div>

                {/* One-line pointer, not a second CI push access section: its
                    home is the "CI push access" Settings sub-tab. */}
                <p
                  className="text-meta text-fg-tertiary"
                  data-testid="project-settings-push-access"
                >
                  CI pipelines can also submit changes for review under these
                  rules; set that up in{" "}
                  <Link
                    href={pushPrincipalsHref}
                    className="text-primary underline-offset-4 hover:underline"
                    data-testid="project-settings-push-access-link"
                  >
                    CI push access
                  </Link>
                  .
                </p>
              </div>
            </SectionCard>
          </section>

          {/* ── Danger zone ───────────────────────────────────────────── */}
          <section id="danger-zone" className="scroll-mt-20" aria-label="Danger zone">
            <SectionCard
              title="Danger zone"
              icon={TriangleAlert}
              testId="project-settings-danger-zone"
              className="border-destructive/40"
            >
              <div className="flex flex-col divide-y divide-border">
                <DangerRow
                  title={suspendItem && !suspendItem.destructive ? "Resume agent" : "Suspend agent"}
                  description={
                    suspendItem && !suspendItem.destructive
                      ? "The agent is suspended. Resuming lets it act again under its policy."
                      : "Revokes the agent's tokens and denies every action until you resume it."
                  }
                  reason={suspendUnavailableReason}
                  testId="project-settings-danger-suspend-row"
                >
                  <Button
                    type="button"
                    size="sm"
                    variant={suspendItem && !suspendItem.destructive ? "outline" : "destructive"}
                    disabled={!suspendItem || suspendItem.disabled}
                    onClick={() => suspendItem?.onSelect()}
                    data-testid="project-settings-danger-suspend"
                  >
                    <ShieldOff aria-hidden />
                    {suspendItem ? suspendItem.label : "Suspend"}
                  </Button>
                </DangerRow>

                <DangerRow
                  title="Archive project"
                  description={`Removes the project from the workspace. It is permanently deleted after 30 days. ${archiveAgentNote}`}
                  reason={
                    workspaceEffective.actions !== undefined && !canArchive
                      ? "Needs permission to delete projects in this workspace. Ask a workspace owner."
                      : null
                  }
                  testId="project-settings-danger-archive-row"
                >
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    disabled={!canArchive || archiveM.isPending}
                    onClick={() => setArchiveOpen(true)}
                    data-testid="project-settings-danger-archive"
                  >
                    <Archive aria-hidden />
                    Archive
                  </Button>
                </DangerRow>
              </div>
            </SectionCard>
          </section>
        </div>
      </div>

      {suspendAction.dialog}

      <ConfirmActionDialog
        open={archiveOpen}
        onOpenChange={setArchiveOpen}
        title={`Archive ${project.name}?`}
        consequence={[
          "The project, its agent and its settings are removed from the workspace.",
          "It is kept for 30 days and then permanently deleted.",
          archiveAgentNote,
        ]}
        confirmLabel="Archive project"
        cancelLabel="Keep project"
        tone="danger"
        applies="now"
        typedConfirm={project.slug}
        pending={archiveM.isPending}
        onConfirm={() => archiveM.mutateAsync()}
        testId="project-settings-archive-dialog"
      />
    </section>
  )
}

function DangerRow({
  title,
  description,
  reason,
  testId,
  children,
}: {
  title: string
  description: string
  /** Why the action is unavailable; `null` when it is available. */
  reason: string | null
  testId: string
  children: ReactNode
}) {
  return (
    <div
      className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
      data-testid={testId}
    >
      <div className="min-w-0 flex-1">
        <p className="text-body font-medium text-foreground">{title}</p>
        <p className="text-meta text-fg-tertiary">{description}</p>
        {reason && (
          <p className="mt-1 text-meta text-fg-secondary" data-testid={`${testId}-reason`}>
            {reason}
          </p>
        )}
      </div>
      {children}
    </div>
  )
}
