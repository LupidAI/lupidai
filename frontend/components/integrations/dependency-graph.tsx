"use client"

/**
 * Small HTML/CSS dependency graph for an addon's `requires` chain.
 *
 * Renders a flat list of immediate dependencies with their current
 * effective enable status (green check / red x). Each row is a
 * navigable link to that dependency's detail page. Nested levels
 * (transitive `requires`) are listed inline as a sub-list (~3-deep
 * max in the v1 catalog).
 *
 * No external graph library — pure shadcn + Lucide.
 */

import Link from "next/link"
import { Check, X } from "lucide-react"

import type { AddonCatalogEntry } from "@/lib/types"
import type { ScopeKind } from "@/lib/actions"
import type { EffectiveAddonValue } from "@/components/integrations/integration-card-state"
import { IntegrationIcon } from "@/components/integrations/integration-icon"

export interface DependencyGraphProps {
  addon: AddonCatalogEntry
  catalog: AddonCatalogEntry[]
  effectiveMap: Record<string, EffectiveAddonValue> | undefined
  scope: { kind: ScopeKind; id: string }
}

export function DependencyGraph({
  addon,
  catalog,
  effectiveMap,
  scope,
}: DependencyGraphProps) {
  if (addon.requires.length === 0) return null

  const catalogById = new Map(catalog.map((c) => [c.id, c]))

  return (
    <section data-testid={`integration-dependency-graph-${addon.id}`}>
      <h3 className="mb-2 text-sm font-medium">Dependencies</h3>
      <ul className="space-y-2">
        {addon.requires.map((depId) => (
          <DependencyRow
            key={depId}
            depId={depId}
            catalogById={catalogById}
            effectiveMap={effectiveMap}
            scope={scope}
            depth={0}
          />
        ))}
      </ul>
    </section>
  )
}

function DependencyRow({
  depId,
  catalogById,
  effectiveMap,
  scope,
  depth,
}: {
  depId: string
  catalogById: Map<string, AddonCatalogEntry>
  effectiveMap: Record<string, EffectiveAddonValue> | undefined
  scope: { kind: ScopeKind; id: string }
  depth: number
}) {
  const entry = catalogById.get(depId)
  const enabled = effectiveMap?.[depId]?.enabled === true

  const href = `/integrations/${depId}?scope=${scope.kind}${
    scope.id ? `&id=${scope.id}` : ""
  }`

  return (
    <li
      className="flex flex-col gap-1"
      style={{ marginLeft: depth * 16 }}
      data-testid={`integration-dep-row-${depId}`}
    >
      <div className="flex items-center gap-2 text-sm">
        {entry && (
          <IntegrationIcon
            name={entry.icon_name}
            className="h-4 w-4 text-muted-foreground"
          />
        )}
        <Link href={href} className="font-medium hover:underline">
          {entry?.name ?? depId}
        </Link>
        {enabled ? (
          <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
            <Check className="h-3 w-3" aria-hidden />
            enabled
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-xs text-red-600 dark:text-red-400">
            <X className="h-3 w-3" aria-hidden />
            not enabled
          </span>
        )}
      </div>
      {entry && entry.requires.length > 0 && depth < 2 && (
        <ul className="space-y-1">
          {entry.requires.map((nested) => (
            <DependencyRow
              key={nested}
              depId={nested}
              catalogById={catalogById}
              effectiveMap={effectiveMap}
              scope={scope}
              depth={depth + 1}
            />
          ))}
        </ul>
      )}
    </li>
  )
}
