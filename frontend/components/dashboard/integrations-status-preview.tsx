"use client"

/**
 * Integrations status preview.
 *
 * Displays up to 6 add-ons (preferring enabled ones, then disabled ones to
 * fill) with on/off state + category tag. Cross-references the effective
 * addons map against the catalog so we can show human-readable names +
 * categories. A "Manage →" link takes the operator to the project's
 * `/integrations` page.
 *
 * Renders gracefully when nothing is enabled (shows "No integrations
 * enabled" + the manage link).
 */

import Link from "next/link"
import { useMemo } from "react"
import { Plug } from "lucide-react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type {
  AddonCatalogResponse,
  EffectiveAddonsResponse,
} from "@/lib/types"
import { cn } from "@/lib/utils"

import { DashboardCard } from "./dashboard-card"

interface Props {
  projectId: string
  workspaceId: string
  effectiveAddons: EffectiveAddonsResponse
}

const MAX_ROWS = 6

interface Row {
  id: string
  name: string
  category: string
  enabled: boolean
}

export function IntegrationsStatusPreview({
  projectId,
  workspaceId,
  effectiveAddons,
}: Props) {
  const catalogQuery = useQuery<AddonCatalogResponse>({
    queryKey: ["addons", "catalog"],
    queryFn: () => api.addons.getCatalog(),
    staleTime: 60 * 60 * 1000,
  })

  const rows = useMemo<Row[]>(() => {
    const catalog = catalogQuery.data?.addons ?? []
    const byId = new Map(catalog.map((a) => [a.id, a]))
    const effective = effectiveAddons.addons ?? {}

    const all: Row[] = Object.entries(effective).map(([id, v]) => {
      const meta = byId.get(id)
      return {
        id,
        name: meta?.name ?? id,
        category: meta?.category ?? "—",
        enabled: v.enabled === true,
      }
    })
    // Prefer enabled rows first, fill remaining slots with disabled rows
    // so the operator always sees something even when nothing is on.
    all.sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1
      return a.name.localeCompare(b.name)
    })
    return all.slice(0, MAX_ROWS)
  }, [catalogQuery.data, effectiveAddons])

  const enabledCount = rows.filter((r) => r.enabled).length
  const subtitle =
    rows.length === 0
      ? "No integrations configured"
      : `${enabledCount} of ${rows.length} enabled`

  const cta = (
    <Link
      href={`/workspaces/${workspaceId}/projects/${projectId}/integrations`}
      data-testid="integrations-preview-manage"
      className="text-xs text-muted-foreground hover:text-foreground"
    >
      Manage →
    </Link>
  )

  const title = (
    <span className="inline-flex items-center gap-2">
      <Plug className="size-3.5" aria-hidden />
      Integrations
    </span>
  )

  return (
    <DashboardCard
      title={title}
      subtitle={subtitle}
      cta={cta}
      testId="integrations-preview"
    >
      {rows.length === 0 ? (
        <div className="py-3 text-sm text-muted-foreground">
          No integrations enabled yet.
        </div>
      ) : (
        <ul
          className="flex flex-col gap-1.5"
          data-testid="integrations-preview-list"
        >
          {rows.map((r) => (
            <li
              key={r.id}
              data-testid="integrations-preview-row"
              className="flex items-center justify-between gap-2 text-xs"
            >
              <div className="min-w-0">
                <div className="truncate font-medium text-foreground">
                  {r.name}
                </div>
                <div className="font-mono text-meta text-fg-secondary">
                  {r.category}
                </div>
              </div>
              <span
                className={cn(
                  "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-meta font-medium",
                  r.enabled
                    ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                    : "bg-muted/40 text-muted-foreground",
                )}
              >
                <span
                  className={cn(
                    "size-1.5 rounded-full",
                    r.enabled ? "bg-emerald-500" : "bg-muted-foreground/40",
                  )}
                  aria-hidden
                />
                {r.enabled ? "On" : "Off"}
              </span>
            </li>
          ))}
        </ul>
      )}
    </DashboardCard>
  )
}
