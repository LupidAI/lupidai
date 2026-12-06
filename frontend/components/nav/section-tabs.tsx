"use client"

/**
 * SectionTabs — the sub-tab row under the top bar (UX plan §3a, W2-T5).
 *
 * Driven by the one nav config: `resolveNav(scope, ctx)` + `activeItem()`.
 * When the destination the current URL belongs to has `children`, this
 * renders an underline row of links (one per non-hidden child) with
 * `aria-current="page"` on the active one. Otherwise it renders nothing, so
 * a scope layout can mount it unconditionally.
 *
 * Each child carries `data-testid={legacyTestId ?? \`subtab-${id}\`}` so the
 * pre-W2 strip ids (`project-tab-sessions`, `workspace-tab-access`, …) keep
 * resolving. A child whose add-on is off is muted, not hidden (Principle
 * 10): it shows the reason in a tooltip with a link to turn the add-on on.
 *
 * `useSectionNav(scope, opts)` is exported for the scope layouts, which need
 * the layout mode too: its `bleed` flag picks the `PageContainer` mode.
 * `bleed` is resolved independently of RBAC (FR-T1 follow-up): unresolved
 * effective actions fail closed and hide action-gated items, which would
 * otherwise drop the active match and render an edge-to-edge page (Events,
 * Guided builder) padded until the actions load, or for good if the query
 * errors. Visibility is about who may see a tab; layout is about the route.
 * It takes the project kind / effective add-ons as options instead of
 * reading `useProjectContext()`, because the project layout renders the
 * chrome *before* the project query has resolved (UX-09: deep links show
 * chrome immediately), when no provider exists yet.
 */

import Link from "next/link"
import { usePathname } from "next/navigation"
import { Lock } from "lucide-react"

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useAuth } from "@/hooks/use-auth"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { scopeIdsFromPath } from "@/hooks/use-active-scope"
import { ALL_ACTIONS, type Action, type ActionScope } from "@/lib/actions"
import { activeItem, resolveNav } from "@/lib/nav/resolve"
import type {
  ActiveNavMatch,
  NavAddonState,
  NavScope,
  ResolvedNavItem,
  ResolvedNavSection,
} from "@/lib/nav/types"
import type { ProjectKind } from "@/lib/types"
import { cn } from "@/lib/utils"

export type SectionTabsScope = Extract<NavScope, "workspace" | "project" | "tenant">

export interface SectionNavOptions {
  /** Project kind (project scope). `undefined` while loading hides kind-gated items. */
  kind?: ProjectKind | null
  /** Effective add-ons (project scope). `undefined` while loading leaves add-on-gated items visible. */
  effectiveAddons?: NavAddonState | null
}

export interface SectionNav {
  sections: ResolvedNavSection[]
  /** The active destination among the items the viewer can see (drives the tab strip). */
  active: ActiveNavMatch | null
  /**
   * Whether the current route renders edge-to-edge (`PageContainer bleed`).
   * RBAC-independent: stable while effective actions load or after they fail.
   */
  bleed: boolean
  pathname: string
}

/**
 * Every action, so the layout-mode resolve ignores RBAC. Never used for
 * visibility: the tab strip and every other renderer use the real actions.
 */
const LAYOUT_ACTIONS: ReadonlySet<Action> = new Set(ALL_ACTIONS)

const NAV_LABEL: Record<SectionTabsScope, string> = {
  workspace: "Workspace section",
  project: "Project section",
  tenant: "Tenant section",
}

/**
 * The resolved nav + active destination for `scope` at the current URL.
 * Ids come from the pathname (raw segments, so they match the URL the
 * links must build), RBAC from `useEffectiveActions`, role from `useAuth`.
 */
export function useSectionNav(scope: SectionTabsScope, opts: SectionNavOptions = {}): SectionNav {
  const pathname = usePathname() ?? ""
  const { workspaceSegment, projectSegment } = scopeIdsFromPath(pathname)
  const { role, user } = useAuth()

  const actionScope: ActionScope =
    scope === "project"
      ? { kind: "project", id: projectSegment ?? "" }
      : scope === "workspace"
        ? { kind: "workspace", id: workspaceSegment ?? "" }
        : { kind: "tenant", id: user?.tenant_id ?? "" }
  const { actions } = useEffectiveActions(actionScope)

  const ctx = {
    ws: workspaceSegment,
    p: projectSegment,
    kind: opts.kind,
    effectiveAddons: opts.effectiveAddons,
    role,
  }
  const sections = resolveNav(scope, { ...ctx, actions })
  const active = activeItem(pathname, sections)
  // Layout mode: same match, RBAC treated as permissive. Kind and role still
  // apply, so a route owned by another project kind never picks the mode.
  const layoutMatch = activeItem(pathname, resolveNav(scope, { ...ctx, actions: LAYOUT_ACTIONS }))
  return { sections, active, bleed: layoutMatch?.bleed === true, pathname }
}

export interface SectionTabsProps extends SectionNavOptions {
  scope: SectionTabsScope
  className?: string
}

function childTestId(child: ResolvedNavItem): string {
  return child.item.legacyTestId ?? `subtab-${child.id}`
}

const TAB_BASE =
  "inline-flex h-10 shrink-0 items-center gap-1.5 border-b-2 px-1 text-body whitespace-nowrap transition-colors"

export function SectionTabs({ scope, className, ...opts }: SectionTabsProps) {
  const { active, bleed } = useSectionNav(scope, opts)
  if (!active) return null
  const children = active.item.children.filter((c) => c.state !== "hidden")
  if (children.length === 0) return null
  // Principle 6 (one gutter): the link row shares PageContainer's centred
  // max-width so the tabs line up with the PageHeader on wide viewports.
  // A bleed destination (explorer/canvas) has no max-width, so neither do its
  // tabs. `bleed` is the hook's RBAC-independent layout mode, so the row and
  // the PageContainer below it always agree.

  return (
    <nav
      aria-label={NAV_LABEL[scope]}
      data-testid="section-tabs"
      data-scope={scope}
      data-nav-id={active.item.id}
      data-width={bleed ? "bleed" : "default"}
      className={cn(
        "w-full min-w-0 overflow-x-auto border-b border-border bg-background",
        className,
      )}
    >
      <div
        data-testid="section-tabs-row"
        className={cn(
          "flex w-full min-w-0 items-end gap-4 px-4 md:px-6",
          !bleed && "mx-auto max-w-[1440px]",
        )}
      >
        {children.map((child) => {
          const isActive = active.child?.id === child.id
          const Icon = child.item.icon
          if (child.state === "disabled") {
            const reason = child.disabledReason ?? "Not available"
            // Focusable (Principle 10): keyboard + screen-reader users must be
            // able to reach the tab, read the reason and follow the enable link.
            // Mirrors the sidebar's disabled row (a link to `enableHref`).
            // A deep link can land *on* a locked route (e.g. `/alert-rules` with
            // the Alerts add-on off): that tab is still the current one, so it
            // keeps `aria-current` + the active underline while staying locked.
            const disabledProps = {
              "data-testid": childTestId(child),
              "data-nav-id": child.id,
              "data-state": "disabled",
              "data-active": isActive ? "true" : "false",
              "aria-disabled": "true",
              "aria-current": isActive ? ("page" as const) : undefined,
              className: cn(
                TAB_BASE,
                "cursor-not-allowed text-fg-tertiary",
                isActive ? "border-primary font-medium" : "border-transparent",
              ),
            } as const
            return (
              <Tooltip key={child.id}>
                <TooltipTrigger
                  render={
                    child.enableHref ? (
                      <Link href={child.enableHref} {...disabledProps} />
                    ) : (
                      <span tabIndex={0} {...disabledProps} />
                    )
                  }
                >
                  <Icon className="size-4" strokeWidth={1.75} aria-hidden />
                  <span>{child.item.label}</span>
                  <Lock className="size-3" aria-hidden />
                  <span className="sr-only">
                    {" — "}
                    {reason}
                    {child.enableHref ? ". Opens the add-on settings." : ""}
                  </span>
                </TooltipTrigger>
                <TooltipContent>
                  {child.enableHref ? (
                    <Link href={child.enableHref} className="underline underline-offset-2">
                      {reason}
                    </Link>
                  ) : (
                    <span>{reason}</span>
                  )}
                </TooltipContent>
              </Tooltip>
            )
          }
          return (
            <Link
              key={child.id}
              href={child.href}
              aria-current={isActive ? "page" : undefined}
              data-testid={childTestId(child)}
              data-nav-id={child.id}
              data-active={isActive ? "true" : "false"}
              className={cn(
                TAB_BASE,
                isActive
                  ? "border-primary font-medium text-foreground"
                  : "border-transparent text-fg-secondary hover:border-border hover:text-foreground",
              )}
            >
              <Icon className="size-4" strokeWidth={1.75} aria-hidden />
              <span>{child.item.label}</span>
            </Link>
          )
        })}
      </div>
    </nav>
  )
}
