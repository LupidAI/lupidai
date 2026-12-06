"use client"
/**
 * R34 — Spec-3 capability tree.
 *
 * Renders the flat `CapabilityNode[]` (Z1 contract: backend ships a flat
 * list with `parent_id`, the frontend assembles the hierarchy) as a nested
 * tree, one row per capability, with the effective ON/OFF state and a
 * per-node toggle.
 *
 * Toggle semantics (delegated to the parent via `onToggle` / `onReset`):
 *   - A node with an explicit `override_value` shows a "reset to default"
 *     affordance; nodes without an override show the catalog default.
 *   - Write controls are disabled when `canWrite` is false (viewer role) or
 *     when `customer_visible` is false (system-level gate — the toggle API
 *     rejects PUT on hidden caps regardless of role, mirrored here so the
 *     operator never fires a doomed request).
 *
 * The cascade-confirm dialog is owned by the page, not this component — this
 * component just reports the intended `(capId, enabled)` change upward.
 */
import { useMemo } from "react"
import { ChevronRight, RotateCcw } from "lucide-react"

import { Switch } from "@/components/ui/switch"
import { cn } from "@/lib/utils"
import type { CapabilityNode } from "@/lib/types"

const RISK_CHIP: Record<string, string> = {
  low: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  high: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
}

interface TreeNode extends CapabilityNode {
  children: TreeNode[]
  depth: number
}

/**
 * Assemble the flat list into a forest. Roots are nodes whose `parent_id`
 * is null OR whose parent is not present in the catalog (orphans surface as
 * roots rather than vanishing). Child order preserves the server order
 * (which is the canonical catalog order).
 */
function buildForest(nodes: CapabilityNode[]): TreeNode[] {
  const byId = new Map<string, TreeNode>()
  for (const n of nodes) {
    byId.set(n.id, { ...n, children: [], depth: 0 })
  }
  const roots: TreeNode[] = []
  for (const n of nodes) {
    const node = byId.get(n.id)
    if (!node) continue
    const parent = n.parent_id != null ? byId.get(n.parent_id) : undefined
    if (parent) {
      parent.children.push(node)
    } else {
      roots.push(node)
    }
  }
  // Assign depth via a DFS so indentation matches nesting.
  const assignDepth = (node: TreeNode, depth: number) => {
    node.depth = depth
    for (const c of node.children) assignDepth(c, depth + 1)
  }
  for (const r of roots) assignDepth(r, 0)
  return roots
}

/** Flatten the forest to a pre-order list for rendering. */
function flatten(roots: TreeNode[]): TreeNode[] {
  const out: TreeNode[] = []
  const walk = (node: TreeNode) => {
    out.push(node)
    for (const c of node.children) walk(c)
  }
  for (const r of roots) walk(r)
  return out
}

export interface CapabilityTreeProps {
  capabilities: CapabilityNode[]
  /** Whether the operator may write (operator role or higher). */
  canWrite: boolean
  /** Per-node toggle is pending (capId currently being mutated). */
  pendingCapId?: string | null
  /**
   * POLR-2 — capabilities whose latest toggle returned 202
   * `queued_awaiting_approval`. Keyed by capability id → the revision id an
   * approver must sign. Such caps render a "pending approval" badge and their
   * effective state stays at the (unchanged) server value: the change is NOT
   * applied yet.
   */
  pendingApprovalCapIds?: Record<string, string>
  /** Request the parent to apply an explicit override. */
  onToggle: (cap: CapabilityNode, enabled: boolean) => void
  /** Request the parent to reset an explicit override to the default. */
  onReset: (cap: CapabilityNode) => void
}

export function CapabilityTree({
  capabilities,
  canWrite,
  pendingCapId,
  pendingApprovalCapIds,
  onToggle,
  onReset,
}: CapabilityTreeProps): React.JSX.Element {
  const rows = useMemo(() => flatten(buildForest(capabilities)), [capabilities])

  return (
    <div
      data-testid="capability-tree"
      className="rounded-none border border-border overflow-hidden divide-y divide-border/30"
    >
      {rows.map((node) => {
        const hasOverride = node.override_value !== null
        const isPending = pendingCapId === node.id
        const pendingRevisionId = pendingApprovalCapIds?.[node.id]
        const writeDisabled = !canWrite || !node.customer_visible || isPending
        return (
          <div
            key={node.id}
            data-testid={`capability-node-${node.id}`}
            data-effective={node.effective ? "on" : "off"}
            data-has-override={hasOverride ? "true" : "false"}
            data-pending-approval={pendingRevisionId ? "true" : "false"}
            className="flex items-center gap-3 px-3 py-2.5 hover:bg-muted/20 transition-colors"
          >
            {/* Indent guide + label */}
            <div
              className="flex items-center gap-1.5 min-w-0 flex-1"
              style={{ paddingLeft: `${node.depth * 18}px` }}
            >
              {node.depth > 0 && (
                <ChevronRight
                  className="size-3 shrink-0 text-fg-tertiary"
                  aria-hidden
                />
              )}
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="text-body font-medium text-foreground truncate">
                    {node.display ?? node.id}
                  </span>
                  <span
                    className={cn(
                      "shrink-0 inline-flex items-center rounded-full border px-1.5 py-0 text-meta font-medium uppercase tracking-mono",
                      RISK_CHIP[node.risk] ?? RISK_CHIP.medium,
                    )}
                    title={`Risk: ${node.risk}`}
                  >
                    {node.risk}
                  </span>
                  {!node.customer_visible && (
                    <span
                      data-testid={`capability-hidden-${node.id}`}
                      className="shrink-0 inline-flex items-center rounded-full border border-border bg-muted/30 px-1.5 py-0 text-meta font-medium uppercase tracking-mono text-muted-foreground"
                      title="System-level capability — not customer-toggleable"
                    >
                      hidden
                    </span>
                  )}
                  {hasOverride && (
                    <span
                      data-testid={`capability-override-${node.id}`}
                      className="shrink-0 inline-flex items-center rounded-full border border-sky-500/30 bg-sky-500/10 px-1.5 py-0 text-meta font-medium uppercase tracking-mono text-sky-700 dark:text-sky-300"
                      title={`Explicit override: ${node.override_value ? "ON" : "OFF"}`}
                    >
                      override
                    </span>
                  )}
                  {pendingRevisionId && (
                    <span
                      data-testid={`capability-pending-approval-${node.id}`}
                      className="shrink-0 inline-flex items-center rounded-full border border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-meta font-medium uppercase tracking-mono text-amber-700 dark:text-amber-300"
                      title={`Awaiting approval · Revision ${pendingRevisionId}`}
                    >
                      pending approval · #{pendingRevisionId.slice(0, 8)}
                    </span>
                  )}
                </div>
                {node.display !== null && node.display !== node.id && (
                  <span className="block font-mono text-meta text-fg-secondary truncate">
                    {node.id}
                  </span>
                )}
                {node.description && (
                  <span className="block text-meta text-fg-tertiary truncate">
                    {node.description}
                  </span>
                )}
              </div>
            </div>

            {/* Default + effective state */}
            <span className="shrink-0 text-meta text-fg-tertiary tabular-nums hidden sm:inline">
              default {node.default}
            </span>
            <span
              data-testid={`capability-effective-${node.id}`}
              className={cn(
                "shrink-0 text-meta font-medium tabular-nums w-8 text-right",
                node.effective
                  ? "text-emerald-600 dark:text-emerald-400"
                  : "text-fg-tertiary",
              )}
            >
              {node.effective ? "ON" : "OFF"}
            </span>

            {/* Reset override */}
            {hasOverride && canWrite && node.customer_visible && (
              <button
                type="button"
                data-testid={`capability-reset-${node.id}`}
                onClick={() => onReset(node)}
                disabled={isPending}
                title="Reset to catalog default"
                aria-label={`Reset ${node.display ?? node.id} to default`}
                className="shrink-0 text-fg-tertiary hover:text-foreground transition-colors disabled:opacity-40"
              >
                <RotateCcw className="size-3.5" aria-hidden />
              </button>
            )}

            {/* Toggle */}
            <Switch
              data-testid={`capability-toggle-${node.id}`}
              checked={node.effective}
              disabled={writeDisabled}
              onCheckedChange={(checked) => onToggle(node, checked)}
              aria-label={`Toggle ${node.display ?? node.id}`}
            />
          </div>
        )
      })}
    </div>
  )
}
