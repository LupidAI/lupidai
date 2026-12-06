"use client"
/**
 * R36 — Customer classification write control.
 *
 * A small popover form that sets the customer tier + resolved flag (and
 * an optional display name) on one scope entry, via
 * `api.customers.classify` → `PATCH /tenants/:tid/scopes/:dim/:value`.
 * On success it invalidates the agent's scope queries so the class chip
 * re-derives from "Unattributed" to the chosen tier everywhere the
 * value appears (Customers list, drill-in header, Audit/Sessions facets
 * all read the same `scope_index`).
 *
 * Write gate: operator role only — mirrors the backend's inline
 * `require_role(OperatorRole::Operator)` on the PATCH handler
 * (`crates/agentum-api/src/routes/scopes.rs:286`). Read-only operators
 * (viewers) get nothing rendered. The backend is the source of truth;
 * this gate just avoids showing a control that would 403.
 *
 * Classification rule (server-side, `scopes.rs:144`):
 *   resolved && tier != "free"  → class "customer"
 *   resolved && tier == "free"  → class "free"
 *   otherwise                   → class "unattributed"
 * We surface the tier choices that map onto those branches plus an
 * explicit "Unattributed (reset)" that clears `resolved`.
 */
import { useId, useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Tag } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Popover,
  PopoverContent,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import type { ScopeEntry } from "@/lib/types"
import { cn } from "@/lib/utils"

/**
 * Operator-selectable tiers. The `tier` string rides through to
 * `metadata.customer_tier`; `resolved` is whether the entry counts as
 * classified at all. "unattributed" is the reset path (resolved=false).
 *
 * `enterprise`/`paying` both classify as the green "customer" chip — the
 * tier is preserved verbatim so downstream consumers (SIEM, billing) can
 * distinguish them even though the chip palette only has three colours.
 */
const TIER_OPTIONS: ReadonlyArray<{
  value: string
  label: string
  resolved: boolean
}> = [
  { value: "enterprise", label: "Enterprise (paying)", resolved: true },
  { value: "paying", label: "Paying", resolved: true },
  { value: "free", label: "Free", resolved: true },
  { value: "unattributed", label: "Unattributed (reset)", resolved: false },
] as const

/** Pull a string out of the JSONB metadata bag, ignoring non-strings. */
function readMetaString(
  metadata: Record<string, unknown> | undefined,
  key: string,
): string | undefined {
  if (!metadata) return undefined
  const v = metadata[key]
  return typeof v === "string" && v.length > 0 ? v : undefined
}

export interface CustomerClassifyControlProps {
  tenantId: string
  /** The agent this customer scope belongs to. GOV-3: required to write the
   * CANONICAL `customer_tier_map` (the enforcement path), not just the
   * scope-index side-channel. Empty string skips the canonical write. */
  agentId: string
  /** Live-schema scoping dimension (e.g. `"account_id"`). */
  dimension: string
  /** The scope entry being classified. */
  entry: ScopeEntry
  /**
   * Extra React Query keys to invalidate on success, beyond the agent
   * scopes list. The drill-in header keys its scope-list query slightly
   * differently from the tab; both pass their own key here.
   */
  invalidateKeys?: ReadonlyArray<readonly unknown[]>
  /** `sm` (drill-in header) | `xs` (list-row inline). */
  size?: "sm" | "xs"
}

export function CustomerClassifyControl({
  tenantId,
  agentId,
  dimension,
  entry,
  invalidateKeys,
  size = "xs",
}: CustomerClassifyControlProps): React.JSX.Element | null {
  const { isOperator } = useAuth()
  const queryClient = useQueryClient()
  const formId = useId()

  // Seed the form from the entry's current metadata so re-opening the
  // popover shows the existing classification, not a blank default.
  const initialTier = useMemo(() => {
    const resolved =
      (entry.metadata?.resolved as boolean | undefined) ?? false
    if (!resolved) return "unattributed"
    const tier = readMetaString(entry.metadata, "customer_tier")
    // Map the stored tier back onto a known option; an unknown resolved
    // tier still lands on a "paying" customer chip server-side, so
    // default the dropdown to "paying" rather than inventing an option.
    return TIER_OPTIONS.some((o) => o.value === tier && o.resolved)
      ? (tier as string)
      : "paying"
  }, [entry.metadata])

  const initialDisplay = readMetaString(entry.metadata, "display_name") ?? ""

  const [open, setOpen] = useState(false)
  const [tier, setTier] = useState(initialTier)
  const [displayName, setDisplayName] = useState(initialDisplay)

  const mutation = useMutation({
    mutationFn: async () => {
      const opt =
        TIER_OPTIONS.find((o) => o.value === tier) ?? TIER_OPTIONS[3]
      // Scope-index side-channel: display_name + resolved flag. This does NOT
      // feed enforcement (the bundle never reads it).
      await api.customers.classify(tenantId, dimension, entry.value, {
        resolved: opt.resolved,
        customer_tier: opt.value,
        display_name: displayName,
      })
      // GOV-3: ALSO write the CANONICAL tier the bundle assembly reads
      // (customer_tier_map → tier_by_scope), so an operator-set tier actually
      // enforces. A resolved option sets the tier; "unattributed"
      // (resolved:false) clears it (customer falls back to wire/derived tier).
      if (agentId) {
        await api.agents.setCustomerTier(
          agentId,
          entry.value,
          opt.resolved ? opt.value : null,
        )
      }
    },
    onSuccess: () => {
      // Invalidate the agent scopes list(s) — the class chip + display
      // name re-derive on refetch. Both the tab and the drill-in pass
      // their own query keys via `invalidateKeys`; we also invalidate
      // the broad `["agents", ...]` prefix as a backstop.
      for (const key of invalidateKeys ?? []) {
        void queryClient.invalidateQueries({ queryKey: key as unknown[] })
      }
      void queryClient.invalidateQueries({ queryKey: ["agents"] })
      setOpen(false)
    },
  })

  // Read-only operators see nothing — the backend would 403 the PATCH.
  if (!isOperator) return null

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        type="button"
        data-testid={`customer-classify-trigger-${entry.value}`}
        aria-label={`Classify ${entry.value}`}
        render={<Button variant="outline" size={size} />}
      >
        <Tag aria-hidden />
        Classify
      </PopoverTrigger>
      <PopoverContent
        align="end"
        className="w-72 space-y-3"
        data-testid="customer-classify-popover"
      >
        <PopoverHeader>
          <PopoverTitle>Classify customer</PopoverTitle>
        </PopoverHeader>

        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            mutation.mutate()
          }}
        >
          <div className="space-y-1">
            <label
              htmlFor={`${formId}-tier`}
              className="block text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground"
            >
              Tier
            </label>
            <select
              id={`${formId}-tier`}
              data-testid="customer-classify-tier"
              value={tier}
              onChange={(e) => setTier(e.target.value)}
              className={cn(
                "h-8 w-full rounded-md border border-border bg-card px-2 text-xs",
                "focus:border-primary/40 focus:outline-none",
              )}
            >
              {TIER_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1">
            <label
              htmlFor={`${formId}-display`}
              className="block text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground"
            >
              Display name <span className="normal-case font-normal">(optional)</span>
            </label>
            <input
              id={`${formId}-display`}
              type="text"
              data-testid="customer-classify-display"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder={entry.value}
              className={cn(
                "h-8 w-full rounded-md border border-border bg-card px-2 text-xs",
                "placeholder:text-fg-tertiary focus:border-primary/40 focus:outline-none",
              )}
            />
          </div>

          {mutation.isError && (
            <p
              role="alert"
              data-testid="customer-classify-error"
              className="text-meta text-rose-700 dark:text-rose-300"
            >
              {mutation.error instanceof Error
                ? mutation.error.message
                : "Failed to classify."}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setOpen(false)}
              disabled={mutation.isPending}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              data-testid="customer-classify-save"
              disabled={mutation.isPending}
            >
              {mutation.isPending ? "Saving…" : "Save"}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  )
}
