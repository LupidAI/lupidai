"use client"

/**
 * `<ActionGate>` component.
 *
 * Gates `children` on whether the current operator has `action` at
 * `scope`. Three fallback modes:
 *
 *   - "disabled-with-tooltip" (default): renders children wrapped in an
 *     `aria-disabled` div with `pointer-events: none`, plus a tooltip
 *     explaining why it's disabled.
 *   - "hide": renders nothing.
 *   - "show-readonly": renders children with `aria-disabled` but without
 *     the tooltip — for cases where the CTA itself is meaningful as a
 *     "you can see this exists but can't act on it" affordance.
 *
 * Loading state: `useEffectiveActions(scope).actions` is `undefined`
 * while the live `/me/effective-actions` query is in-flight. <ActionGate>
 * renders an inert placeholder in that case (NOT the deny fallback), so
 * gated CTAs don't flicker disabled on first paint. The placeholder
 * mirrors the children's footprint via `visibility: hidden` so the
 * layout doesn't reflow when the set resolves.
 *
 * The hook talks to the live backend endpoint instead of computing a
 * coarse-role static map. The shape returned by the hook is a rich
 * `{ actions, isLoading, isError, role }`; this component reads only
 * `actions` and otherwise behaves identically.
 */

import type { ReactNode } from "react"

import type { Action, ActionScope } from "@/lib/actions"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"

export type ActionGateFallback =
  | "disabled-with-tooltip"
  | "hide"
  | "show-readonly"

export interface ActionGateProps {
  action: Action
  scope: ActionScope
  /** Default: `"disabled-with-tooltip"`. */
  fallback?: ActionGateFallback
  /** Optional override for the tooltip copy. */
  tooltip?: ReactNode
  children: ReactNode
}

export function ActionGate({
  action,
  scope,
  fallback = "disabled-with-tooltip",
  tooltip,
  children,
}: ActionGateProps) {
  const { actions: allowed } = useEffectiveActions(scope)

  // Loading: inert placeholder, NOT deny.
  if (allowed === undefined) {
    return (
      <div
        aria-busy="true"
        data-testid="action-gate-loading"
        style={{ visibility: "hidden" }}
      >
        {children}
      </div>
    )
  }

  if (allowed.has(action)) {
    return <>{children}</>
  }

  switch (fallback) {
    case "hide":
      return null

    case "show-readonly":
      return (
        <div
          data-testid="action-gate-readonly"
          aria-disabled="true"
          className="opacity-60"
        >
          {children}
        </div>
      )

    case "disabled-with-tooltip":
    default:
      return (
        <Tooltip>
          <TooltipTrigger
            render={(props) => (
              <div
                {...props}
                data-testid="action-gate-disabled"
                aria-disabled="true"
                className={cn("inline-block opacity-50 pointer-events-none")}
              >
                {children}
              </div>
            )}
          />
          <TooltipContent>
            {tooltip ?? "Your role does not allow this action"}
          </TooltipContent>
        </Tooltip>
      )
  }
}
