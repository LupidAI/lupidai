"use client"
/**
 * Capabilities page (operator console).
 *
 * Thin page wrapper around `<CapabilityManager>`. All query/mutation wiring,
 * the per-customer toggle tree, the cascade-confirm dialog, and the
 * definition-editor flow live in `components/capabilities/capability-manager.tsx`
 * so the SAME surface can also mount as the "Capabilities" tab on the Agent
 * page. Reads identity from `useProjectContext()`.
 *
 * Kind guard (UX-47 / W4-T6): capabilities are an SDK-agent concept. On a
 * project kind the nav config doesn't allow for this item (endpoint
 * projects) the page renders a locked EmptyState instead of an empty
 * registry, using the SAME `allowedKinds` as `lib/nav/config.ts` so the
 * sidebar and the page can never disagree.
 *
 * The coarse on/off flags on the agent record ("Basic flags (legacy)") are a
 * separate model and are NOT wired here.
 */
import { CapabilityManager } from "@/components/capabilities/capability-manager"
import { EmptyState } from "@/components/empty-state"
import { useProjectContext } from "@/contexts/project-context"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { PROJECT_NAV } from "@/lib/nav/config"
import type { NavItem } from "@/lib/nav/types"
import type { ProjectKind } from "@/lib/types"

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

export default function CapabilitiesPage(): React.JSX.Element {
  const { project } = useProjectContext()
  const kind: ProjectKind = project.kind ?? "agent"
  const allowed = navAllowedKinds("capabilities")
  const kindAllowed = !allowed || allowed.length === 0 || allowed.includes(kind)
  const base = `/workspaces/${project.workspace_id}/projects/${project.project_id}`

  if (!kindAllowed) {
    return (
      <div data-testid="capabilities-page">
        <EmptyState
          variant="page"
          tone="locked"
          icon={ENTITY_ICONS.capability}
          title="Capabilities apply to SDK agents"
          description="Per-customer feature switches only exist for agents onboarded with the Lupid SDK. Devices here are governed by policies."
          primaryAction={{ label: "Go to policies", href: `${base}/policies`, testId: "capabilities-kind-guard-policies" }}
          secondaryAction={{ label: "View devices", href: `${base}/devices`, testId: "capabilities-kind-guard-devices" }}
          testId="capabilities-kind-guard"
        />
      </div>
    )
  }

  return (
    <div data-testid="capabilities-page">
      <CapabilityManager showHeading />
    </div>
  )
}
