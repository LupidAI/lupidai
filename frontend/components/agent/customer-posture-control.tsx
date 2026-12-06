"use client"
/**
 * B5 — per-customer governance posture control.
 *
 * A compact popover form (visual sibling of `CustomerClassifyControl`) that
 * sets THIS customer's governance posture override, sitting on top of the
 * agent-global `governance_posture`:
 *
 *   - "observe"  — record would-block signals for this customer but never block.
 *   - "enforce"  — hard-block undeclared tools/MCP for this customer.
 *   - "inherit"  — clear the per-customer override; follow the agent-global
 *                  posture. Sent to the backend as `posture: null`, which
 *                  DELETEs the row (`routes/customer_posture.rs`).
 *
 * Reads the current value from `api.agents.customerPosture(agentId)` (the list
 * of every per-scope override) and finds the row for this `scopeValue`. On save
 * it calls `api.agents.setCustomerPosture(agentId, scopeValue, posture)` and
 * invalidates the posture query so the trigger re-derives.
 *
 * Write gate: Admin only — mirrors the backend's `require_role(Admin)` on the
 * PUT handler (`customer_posture.rs:134`). Non-admins get nothing rendered so
 * we don't show a control that would 403. Read of the list still requires
 * ProjectAgentRead, which admins have.
 */
import { useId, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ShieldCheck } from "lucide-react"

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
import { cn } from "@/lib/utils"

/** The three operator choices. `inherit` maps to `null` on the wire. */
type PostureChoice = "observe" | "enforce" | "inherit"

const CHOICE_OPTIONS: ReadonlyArray<{ value: PostureChoice; label: string }> = [
  { value: "inherit", label: "Inherit (agent default)" },
  { value: "observe", label: "Observe (never block)" },
  { value: "enforce", label: "Enforce (hard-block)" },
] as const

export interface CustomerPostureControlProps {
  /** The agent whose per-customer posture overrides we read/write. */
  agentId: string
  /** The customer's raw scope value (matches `customer_segment_posture.scope_value`). */
  scopeValue: string
  /** `sm` (drill-in header) | `xs` (list-row inline). */
  size?: "sm" | "xs"
}

export function CustomerPostureControl({
  agentId,
  scopeValue,
  size = "sm",
}: CustomerPostureControlProps): React.JSX.Element | null {
  const { isAdmin } = useAuth()
  const queryClient = useQueryClient()
  const formId = useId()

  const postureQ = useQuery({
    queryKey: ["agents", agentId, "customer-posture"],
    queryFn: () => api.agents.customerPosture(agentId),
    enabled: !!agentId && isAdmin,
    staleTime: 60_000,
  })

  // The current override for THIS customer (or "inherit" when no row exists).
  const current: PostureChoice = useMemo(() => {
    const row = postureQ.data?.find((r) => r.scope_value === scopeValue)
    if (row?.posture === "observe" || row?.posture === "enforce") {
      return row.posture
    }
    return "inherit"
  }, [postureQ.data, scopeValue])

  const [open, setOpen] = useState(false)
  const [choice, setChoice] = useState<PostureChoice>(current)

  // Re-seed the select from the freshest server value whenever the popover
  // opens, so a background refetch doesn't leave a stale selection behind.
  const handleOpenChange = (next: boolean) => {
    if (next) setChoice(current)
    setOpen(next)
  }

  const mutation = useMutation({
    mutationFn: (next: PostureChoice) =>
      api.agents.setCustomerPosture(
        agentId,
        scopeValue,
        next === "inherit" ? null : next,
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["agents", agentId, "customer-posture"],
      })
      setOpen(false)
    },
  })

  // Non-admins see nothing — the backend would 403 the PUT.
  if (!isAdmin) return null

  const currentLabel =
    CHOICE_OPTIONS.find((o) => o.value === current)?.value ?? "inherit"

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger
        type="button"
        data-testid={`customer-posture-trigger-${scopeValue}`}
        aria-label={`Set governance posture for ${scopeValue}`}
        render={<Button variant="outline" size={size} />}
      >
        <ShieldCheck aria-hidden />
        Posture: <span className="capitalize">{currentLabel}</span>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        className="w-72 space-y-3"
        data-testid="customer-posture-popover"
      >
        <PopoverHeader>
          <PopoverTitle>Customer posture</PopoverTitle>
        </PopoverHeader>

        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            mutation.mutate(choice)
          }}
        >
          <div className="space-y-1">
            <label
              htmlFor={`${formId}-posture`}
              className="block text-eyebrow font-semibold uppercase tracking-[0.04em] text-muted-foreground"
            >
              Posture
            </label>
            <select
              id={`${formId}-posture`}
              data-testid="customer-posture-select"
              value={choice}
              onChange={(e) => setChoice(e.target.value as PostureChoice)}
              className={cn(
                "h-8 w-full rounded-md border border-border bg-card px-2 text-xs",
                "focus:border-primary/40 focus:outline-none",
              )}
            >
              {CHOICE_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
            <p className="text-meta text-fg-secondary leading-relaxed">
              Overrides the agent-global posture for this customer only.{" "}
              <span className="font-medium text-fg-secondary">Inherit</span>{" "}
              clears the override.
            </p>
          </div>

          {mutation.isError && (
            <p
              role="alert"
              data-testid="customer-posture-error"
              className="text-meta text-rose-700 dark:text-rose-300"
            >
              {mutation.error instanceof Error
                ? mutation.error.message
                : "Failed to set posture."}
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
              data-testid="customer-posture-save"
              disabled={mutation.isPending || choice === current}
            >
              {mutation.isPending ? "Saving…" : "Save"}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  )
}
