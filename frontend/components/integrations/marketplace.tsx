"use client"

/**
 * Add-ons marketplace (UX-51) — one body for both scopes.
 *
 *   - `IntegrationsMarketplace` is the project page body
 *     (`/workspaces/[ws]/projects/[p]/integrations`). Project-scoped:
 *     catalog filtered by the project's kind, effective state for the
 *     project (carries `inherited_config` / `override_config` /
 *     `dismissed_recommendation` so the per-card state machine resolves
 *     locally) and the `?filter=recommended` narrowing.
 *   - `AddonsMarketplaceView` is the shared, data-in presentational body the
 *     workspace page (`/workspaces/[ws]/addons`) also renders.
 *
 * Layout: PageHeader ("Add-ons", one-line description, a "This project" /
 * "This workspace" scope label), a search + category toolbar, then three
 * sections — "Enabled (n)", "Available" (grouped by category) and "Coming
 * soon" (add-ons the catalog lists but that don't enforce yet). Each card
 * shows a single state pill and one matching action (see
 * `integration-card.tsx`).
 *
 * Test-ids: the root is `rootTestId` (`integrations-page` for the project,
 * `workspace-addons-page` for the workspace); the toolbar and sections
 * derive from `testIdPrefix` (`<prefix>-search`, `<prefix>-category-filter`,
 * `<prefix>-section-{enabled,available,soon}`, `<prefix>-category-<c>`).
 */

import { Suspense, useMemo, useState, type ReactNode } from "react"
import Link from "next/link"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { usePathname, useSearchParams } from "next/navigation"
import { ListFilter, SearchX, X } from "lucide-react"

import { api } from "@/lib/api"
import type {
  AddOnCategory,
  AddonCatalogEntry,
  AddonCatalogResponse,
  EffectiveAddonsResponse,
  ProjectKind,
} from "@/lib/types"
import type { ScopeKind } from "@/lib/actions"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { useProjectContext } from "@/contexts/project-context"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import {
  EmptyState,
  type EmptyStateActionSpec,
} from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  IntegrationCard,
  cleanCatalogCopy,
  isOnState,
  pillForCard,
} from "@/components/integrations/integration-card"
import {
  computeCardState,
  type EffectiveAddonValue,
} from "@/components/integrations/integration-card-state"
import { useTenantTier } from "@/hooks/use-tenant-tier"

export const ADDON_CATEGORIES: AddOnCategory[] = [
  "observability",
  "enforcement",
  "identity",
  "compliance",
  "sinks",
  "detection",
  "policy",
]

export function addonCategoryLabel(c: AddOnCategory): string {
  switch (c) {
    case "observability":
      return "Observability"
    case "enforcement":
      return "Enforcement"
    case "identity":
      return "Identity"
    case "compliance":
      return "Compliance"
    case "sinks":
      return "Notifications & sinks"
    case "detection":
      return "Detection"
    case "policy":
      return "Policy"
  }
}

function matchesSearch(query: string) {
  const q = query.trim().toLowerCase()
  if (!q) return () => true
  return (a: AddonCatalogEntry) =>
    a.name.toLowerCase().includes(q) ||
    a.id.toLowerCase().includes(q) ||
    cleanCatalogCopy(a.tagline).toLowerCase().includes(q) ||
    cleanCatalogCopy(a.description).toLowerCase().includes(q)
}

export type AddonSection = "enabled" | "available" | "soon"

/** The inputs the card's own state machine reads, beyond the add-on itself. */
export interface AddonSectionContext {
  /** Tenant tier ("" = unknown → tier never locks, as on the card). */
  tenantTier?: string
  /** Scope being viewed (only affects on-here vs inherited — both "on"). */
  scopeKind?: Extract<ScopeKind, "project" | "workspace">
  projectKind?: ProjectKind
  effectiveMap?: Record<string, EffectiveAddonValue>
}

/**
 * Which section a card lands in, derived from the SAME state the card's pill
 * shows (`computeCardState` → `pillForCard`), so a card in "Enabled" never
 * reads "Off". Coming soon wins (the catalog says it doesn't enforce yet,
 * whatever its toggle says); then anything whose state is on — mandatory, on
 * at this scope, or inherited — is Enabled; everything else is Available.
 *
 * In particular an add-on whose effective toggle is `enabled` but that
 * doesn't apply here (backend applicability `not_applicable`), needs a higher
 * plan, or is for the other project kind lands in Available, matching its
 * "Off · …" pill.
 */
export function addonSection(
  addon: AddonCatalogEntry,
  effective: EffectiveAddonValue | undefined,
  ctx: AddonSectionContext = {},
): AddonSection {
  const posture = addon.enforcement_status ?? effective?.enforcement_status
  const state = computeCardState(
    addon,
    effective,
    ctx.effectiveMap,
    // Archetype only separates "recommended" from "available" — both off.
    undefined,
    ctx.tenantTier ?? "",
    ctx.scopeKind ?? "project",
    ctx.projectKind,
  )
  const pill = pillForCard(state, posture)
  if (pill.status === "soon") return "soon"
  if (pill.status === "on") return "enabled"
  // Deployment-managed: the pill doesn't say on/off, so fall back to the state.
  if (pill.status === "managed" && isOnState(state)) return "enabled"
  return "available"
}

function availabilityRank(
  addon: AddonCatalogEntry,
  effective: EffectiveAddonValue | undefined,
): number {
  // Soft sort only — nothing is hidden. Actionable first, then dormant
  // ("not yet observed"), then deployment-managed, then not-applicable.
  if (effective?.applicability === "not_applicable") return 3
  const posture = addon.enforcement_status ?? effective?.enforcement_status
  if (posture === "plane_level") return 2
  if (effective?.applicability === "unknown") return 1
  return 0
}

function categoryIndex(c: AddOnCategory): number {
  const i = ADDON_CATEGORIES.indexOf(c)
  return i === -1 ? ADDON_CATEGORIES.length : i
}

export interface AddonsMarketplaceViewProps {
  scope: { kind: Extract<ScopeKind, "project" | "workspace">; id: string }
  /** Catalog entries this scope may show (already kind-filtered). */
  catalog: AddonCatalogEntry[]
  /** Effective state map for this scope, keyed by add-on id. */
  effective: Record<string, EffectiveAddonValue> | undefined
  loading: boolean
  error?: Error | null
  onRetry?: () => void
  onMutated: () => void
  projectKind?: ProjectKind
  /** One line under the title. */
  description: ReactNode
  /** Root `data-testid`. */
  rootTestId: string
  /** Prefix for toolbar / section test-ids. */
  testIdPrefix: string
  /** Extra narrowing applied before sectioning (e.g. `?filter=recommended`). */
  extraFilter?: (a: AddonCatalogEntry) => boolean
  /** Shown above the grid while `extraFilter` is active. */
  extraFilterNotice?: ReactNode
  /**
   * Empty-state copy when `extraFilter` alone leaves nothing to show (the
   * scope does have add-ons, the narrowing just ruled them all out).
   */
  extraFilterEmpty?: {
    title: string
    description: string
    action?: EmptyStateActionSpec
  }
}

function SectionHeading({
  title,
  count,
  description,
}: {
  title: string
  count?: number
  description?: string
}) {
  return (
    <div className="flex flex-col gap-0.5">
      <h2 className="text-subhead font-semibold text-foreground">
        {title}
        {count !== undefined && (
          <>
            {" "}
            <span className="font-normal text-fg-tertiary">({count})</span>
          </>
        )}
      </h2>
      {description && (
        <p className="text-meta text-fg-secondary">{description}</p>
      )}
    </div>
  )
}

const GRID = "grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3"

export function AddonsMarketplaceView({
  scope,
  catalog,
  effective,
  loading,
  error,
  onRetry,
  onMutated,
  projectKind,
  description,
  rootTestId,
  testIdPrefix,
  extraFilter,
  extraFilterNotice,
  extraFilterEmpty,
}: AddonsMarketplaceViewProps) {
  const tenantTier = useTenantTier()
  const [search, setSearch] = useState("")
  const [category, setCategory] = useState<AddOnCategory | "all">("all")

  const filtered = useMemo(() => {
    let list = catalog.filter(matchesSearch(search))
    if (category !== "all") list = list.filter((a) => a.category === category)
    if (extraFilter) list = list.filter(extraFilter)
    return list
  }, [catalog, search, category, extraFilter])

  const sections = useMemo(() => {
    const out: Record<AddonSection, AddonCatalogEntry[]> = {
      enabled: [],
      available: [],
      soon: [],
    }
    const ctx: AddonSectionContext = {
      tenantTier,
      scopeKind: scope.kind,
      projectKind,
      effectiveMap: effective,
    }
    for (const a of filtered) {
      out[addonSection(a, effective?.[a.id], ctx)].push(a)
    }
    const byCategoryThenName = (x: AddonCatalogEntry, y: AddonCatalogEntry) =>
      categoryIndex(x.category) - categoryIndex(y.category) ||
      x.name.localeCompare(y.name)
    out.enabled.sort(byCategoryThenName)
    out.soon.sort(byCategoryThenName)
    out.available.sort(
      (x, y) =>
        categoryIndex(x.category) - categoryIndex(y.category) ||
        availabilityRank(x, effective?.[x.id]) -
          availabilityRank(y, effective?.[y.id]) ||
        x.name.localeCompare(y.name),
    )
    return out
  }, [filtered, effective, tenantTier, scope.kind, projectKind])

  const availableByCategory = useMemo(() => {
    const groups = new Map<AddOnCategory, AddonCatalogEntry[]>()
    for (const a of sections.available) {
      const list = groups.get(a.category) ?? []
      list.push(a)
      groups.set(a.category, list)
    }
    return ADDON_CATEGORIES.filter((c) => groups.has(c)).map(
      (c) => [c, groups.get(c) ?? []] as const,
    )
  }, [sections.available])

  const isFiltering = search.trim() !== "" || category !== "all"
  const clearFilters = () => {
    setSearch("")
    setCategory("all")
  }

  // Empty state: the toolbar filters first (they're clearable here); then a
  // caller narrowing (`extraFilter`, e.g. `?filter=recommended`) that ruled
  // everything out — the scope DOES have add-ons, so never say it has none.
  const emptyState: {
    title: string
    description: string
    action?: EmptyStateActionSpec
  } = isFiltering
    ? {
        title: "No add-ons match",
        description: "Try a different search or category.",
        action: { label: "Clear filters", onClick: clearFilters, icon: X },
      }
    : extraFilter
      ? (extraFilterEmpty ?? {
          title: "No add-ons match",
          description: "Nothing matches the current filter.",
        })
      : {
          title: "No add-ons yet",
          description: "There are no add-ons for this scope.",
        }

  const scopeLabel = scope.kind === "project" ? "This project" : "This workspace"
  const ScopeIcon =
    scope.kind === "project" ? ENTITY_ICONS.project : ENTITY_ICONS.workspace

  const renderCard = (addon: AddonCatalogEntry) => (
    <IntegrationCard
      key={addon.id}
      addon={addon}
      effective={effective?.[addon.id]}
      scope={scope}
      projectKind={projectKind}
      catalog={catalog}
      onMutated={onMutated}
    />
  )

  return (
    <section className="flex flex-col gap-6" data-testid={rootTestId}>
      <PageHeader
        icon={ENTITY_ICONS.addon}
        title="Add-ons"
        description={description}
        meta={
          <span
            className="inline-flex items-center gap-1.5"
            data-testid={`${testIdPrefix}-scope`}
          >
            <ScopeIcon className="size-3.5" aria-hidden />
            {scopeLabel}
          </span>
        }
        testId={`${testIdPrefix}-header`}
      />

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <Input
          placeholder="Search add-ons…"
          aria-label="Search add-ons"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="sm:max-w-sm"
          data-testid={`${testIdPrefix}-search`}
        />
        <Select
          value={category}
          onValueChange={(v) => setCategory(v as AddOnCategory | "all")}
        >
          <SelectTrigger
            className="sm:max-w-[220px]"
            aria-label="Category"
            data-testid={`${testIdPrefix}-category-filter`}
          >
            <SelectValue placeholder="All categories">
              {(v: unknown) =>
                typeof v === "string" && v !== "all" && v !== ""
                  ? addonCategoryLabel(v as AddOnCategory)
                  : "All categories"
              }
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All categories</SelectItem>
            {ADDON_CATEGORIES.map((c) => (
              <SelectItem key={c} value={c}>
                {addonCategoryLabel(c)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {extraFilterNotice}
      </div>

      {loading ? (
        <PageSkeleton variant="content" testId={`${testIdPrefix}-loading`} />
      ) : error ? (
        <ErrorState
          title="Couldn't load add-ons"
          description="The add-on catalog didn't load. Try again in a moment."
          onRetry={onRetry}
          details={error}
          testId={`${testIdPrefix}-error`}
        />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={SearchX}
          title={emptyState.title}
          description={emptyState.description}
          primaryAction={emptyState.action}
          variant="panel"
          testId={`${testIdPrefix}-empty`}
        />
      ) : (
        <>
          {sections.enabled.length > 0 && (
            <section
              className="flex flex-col gap-3"
              data-testid={`${testIdPrefix}-section-enabled`}
            >
              <SectionHeading title="Enabled" count={sections.enabled.length} />
              <div className={GRID}>{sections.enabled.map(renderCard)}</div>
            </section>
          )}

          {sections.available.length > 0 && (
            <section
              className="flex flex-col gap-4"
              data-testid={`${testIdPrefix}-section-available`}
            >
              <SectionHeading
                title="Available"
                count={sections.available.length}
              />
              {availableByCategory.map(([c, list]) => (
                <div
                  key={c}
                  className="flex flex-col gap-2"
                  data-testid={`${testIdPrefix}-category-${c}`}
                >
                  <h3 className="text-meta font-medium text-fg-secondary">
                    {addonCategoryLabel(c)}
                  </h3>
                  <div className={GRID}>{list.map(renderCard)}</div>
                </div>
              ))}
            </section>
          )}

          {sections.soon.length > 0 && (
            <section
              className="flex flex-col gap-3"
              data-testid={`${testIdPrefix}-section-soon`}
            >
              <SectionHeading
                title="Coming soon"
                count={sections.soon.length}
                description="Listed in the catalog but not enforcing yet. You can turn them on early to record your choice."
              />
              <div className={GRID}>{sections.soon.map(renderCard)}</div>
            </section>
          )}
        </>
      )}
    </section>
  )
}

// ── Project scope ─────────────────────────────────────────────────────────

export interface IntegrationsMarketplaceProps {
  /** Project context this marketplace is rendered against. Required —
   *  this body is the project-scope page. */
  projectId: string
}

export function IntegrationsMarketplace(props: IntegrationsMarketplaceProps) {
  return (
    <Suspense
      fallback={<PageSkeleton variant="page" testId="integrations-loading" />}
    >
      <IntegrationsMarketplaceInner {...props} />
    </Suspense>
  )
}

function IntegrationsMarketplaceInner({ projectId }: IntegrationsMarketplaceProps) {
  const params = useSearchParams()
  const pathname = usePathname()
  const queryClient = useQueryClient()

  // Read project.kind + project.archetype from context. The marketplace
  // is always mounted inside the project layout, so the context is
  // guaranteed hydrated.
  const { project } = useProjectContext()

  // `?filter=recommended` narrows the grid to archetype-recommended
  // add-ons that are not yet enabled and not dismissed for this project.
  const filterParam = params.get("filter")

  // Catalog is static — 1h staleTime. Scoped by project.kind so endpoint
  // and SDK marketplaces don't share a cached page; the backend
  // pre-filters via `?kind=`.
  const catalogQuery = useQuery<AddonCatalogResponse>({
    queryKey: ["addons", "catalog", project.kind ?? "any"],
    queryFn: () => api.addons.getCatalog(project.kind),
    staleTime: 60 * 60 * 1000,
  })

  // Effective state at this project. The card reads the full map back from
  // this exact cache key for dependency checks.
  const effectiveQuery = useQuery<EffectiveAddonsResponse>({
    queryKey: ["addons", "effective", "project", projectId],
    queryFn: () => api.addons.getEffective(projectId),
    enabled: !!projectId,
  })

  const catalog: AddonCatalogEntry[] = useMemo(
    () =>
      // Defensive: drop cards whose `allowed_kinds` excludes the project's
      // kind. Backend pre-filters via `?kind=` so this only catches stale
      // cached responses surviving a project switch. Empty / undefined
      // `allowed_kinds` = universal.
      (catalogQuery.data?.addons ?? []).filter(
        (a) =>
          a.allowed_kinds === undefined ||
          a.allowed_kinds.length === 0 ||
          (project.kind !== undefined && a.allowed_kinds.includes(project.kind)),
      ),
    [catalogQuery.data, project.kind],
  )

  const effectiveMap = effectiveQuery.data?.addons
  const recommendedOnly = filterParam === "recommended"
  const extraFilter = useMemo(() => {
    if (!recommendedOnly) return undefined
    const archetype = project.archetype
    return (a: AddonCatalogEntry) =>
      a.recommended_for_archetypes.includes(archetype) &&
      effectiveMap?.[a.id]?.enabled !== true &&
      effectiveMap?.[a.id]?.dismissed_recommendation !== true
  }, [recommendedOnly, project.archetype, effectiveMap])

  const onMutated = () => {
    void queryClient.invalidateQueries({
      queryKey: ["addons", "effective", "project", projectId],
    })
  }

  const error = (catalogQuery.error ?? effectiveQuery.error) as Error | null

  return (
    <AddonsMarketplaceView
      scope={{ kind: "project", id: projectId }}
      catalog={catalog}
      effective={effectiveMap}
      loading={catalogQuery.isLoading || effectiveQuery.isLoading}
      error={error}
      onRetry={() => {
        void catalogQuery.refetch()
        void effectiveQuery.refetch()
      }}
      onMutated={onMutated}
      projectKind={project.kind}
      description="Extra governance features for this project. Settings here override the workspace and tenant defaults."
      rootTestId="integrations-page"
      testIdPrefix="integrations"
      extraFilter={extraFilter}
      extraFilterEmpty={{
        title: "No recommended add-ons left to turn on",
        description:
          "Every add-on recommended for this kind of agent is already on or dismissed.",
        action: {
          label: "Show all",
          href: pathname ?? "#",
          icon: ListFilter,
          testId: "integrations-recommended-show-all",
        },
      }}
      extraFilterNotice={
        recommendedOnly ? (
          <span
            className="inline-flex items-center gap-2 text-meta text-fg-secondary sm:ml-auto"
            data-testid="integrations-recommended-filter"
          >
            Showing recommended add-ons you haven&apos;t turned on
            <Link
              href={pathname ?? "#"}
              className="font-medium text-primary underline-offset-4 hover:underline"
            >
              Show all
            </Link>
          </span>
        ) : null
      }
    />
  )
}
