"use client"
import { ShieldCheck, ShieldAlert, HelpCircle } from "lucide-react"

import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"
import type { EffectiveAddonsResponse } from "@/lib/types"

// ─── HITL capability badge (HITL-10) ────────────────────────────────────────
//
// Honesty contract (HITL_REWORK_DESIGN_2026-06-14 §6 + the spec's no-overclaim
// rule): the badge MUST reflect backend truth, never a guess.
//
// The design's full three-state taxonomy is:
//   - `sdk-enforced`   — SDK guard wired (Express/Fastify/NestJS) AND addon on.
//   - `proxy-enforced` — agent routes through R22 AND addon on.
//   - `advisory-only`  — gateway-only / autopatch / NextJS / endpoint-Phase-1:
//                        require_hitl is detected and the action is blocked
//                        (403) but there is no built-in resume loop.
//
// The three states differ ONLY by a DEPLOYMENT fact — "does this agent route
// through R22?" vs "is an SDK framework guard wired?" — and that fact is NOT
// recorded anywhere the console can read:
//   - `Agent` (lib/types.ts) carries no enforcement-plane / SDK-guard field.
//   - `InterceptionHealth.traffic_mode` is written ONLY by the cloud gateway
//     (`agentum-gateway/src/interception_health.rs`); its `https-proxy` value
//     does NOT distinguish a repointed-to-R22 agent from a cloud-gateway agent,
//     and R22 (`agentum-pdp`) never writes interception_health at all.
//   - The HITL addon's applicability is `Always` (it can gate raw completions),
//     so applicability gives no plane signal either.
//
// Rendering `proxy-enforced` for an agent we cannot prove routes through R22 is
// exactly the overclaim this rework exists to kill. So the console shows what
// IS knowable honestly: whether `addon.policy.hitl` is enabled (real approval
// enforcement is available) or not (require_hitl would only be detected, not
// held). The precise plane is surfaced as "available, plane-dependent" copy
// rather than a fabricated sdk/proxy/advisory claim.
//
// Backend field needed to light up the full three-state badge: an
// enforcement-plane / agent-shape signal on the agent record (e.g. an explicit
// `hitl_enforcement: "sdk" | "proxy" | "advisory"` resolved centrally from the
// agent's onboarding shape — SDK-guard registration vs R22 repoint vs
// gateway-only). Until that exists, the console must not guess.

export const HITL_ADDON_ID = "addon.policy.hitl"

// The honest tagged-tool-call copy the design pins. NEVER "HITL for all tool
// calls" — require_hitl is per-action Cedar advice, not a blanket gate.
const HITL_COPY = "Human approval required for tagged tool calls"

type HitlCapabilityState = "available" | "not-enforcing"

interface StateCfg {
  testid: `hitl-capability-${HitlCapabilityState}`
  label: string
  Icon: typeof ShieldCheck
  className: string
  tooltip: string
}

const STATE_CFG: Record<HitlCapabilityState, StateCfg> = {
  available: {
    testid: "hitl-capability-available",
    label: "Approval enforcement available",
    Icon: ShieldCheck,
    className:
      "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25",
    tooltip:
      `${HITL_COPY}. The HITL add-on is enabled, so a require_hitl-tagged ` +
      "tool call can be held for a human decision — synchronously on the R22 " +
      "reverse proxy or via an SDK framework guard (Express / Fastify / " +
      "NestJS). Gateway-only, autopatch and endpoint-Phase-1 agents are " +
      "advisory: the call is blocked (403) but has no built-in resume loop.",
  },
  "not-enforcing": {
    testid: "hitl-capability-not-enforcing",
    label: "Approval not enforced",
    Icon: ShieldAlert,
    className:
      "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/25",
    tooltip:
      `${HITL_COPY} is NOT enforced for this agent. The HITL add-on is ` +
      "disabled, so a require_hitl-tagged tool call is detected but no " +
      "approval is requested — the original deny simply stands. Enable the " +
      "HITL add-on to hold tagged calls for a human decision.",
  },
}

/**
 * Read the live `addon.policy.hitl` enabled flag from the project-effective
 * add-on state. Returns `false` when the add-on is absent or disabled.
 */
export function isHitlAddonEnabled(
  effectiveAddons: EffectiveAddonsResponse | null | undefined,
): boolean {
  return effectiveAddons?.addons?.[HITL_ADDON_ID]?.enabled === true
}

export function HitlCapabilityBadge({
  effectiveAddons,
  className,
}: {
  effectiveAddons: EffectiveAddonsResponse | null | undefined
  className?: string
}) {
  const state: HitlCapabilityState = isHitlAddonEnabled(effectiveAddons)
    ? "available"
    : "not-enforcing"
  const cfg = STATE_CFG[state]
  const Icon = cfg.Icon

  return (
    <TooltipProvider delay={150}>
      <Tooltip>
        <TooltipTrigger
          render={
            <span
              data-testid={cfg.testid}
              data-hitl-state={state}
              className={cn(
                "inline-flex items-center gap-1.5 border px-2 py-0.5 text-meta font-medium rounded-none cursor-help",
                cfg.className,
                className,
              )}
            >
              <Icon className="size-3 shrink-0" aria-hidden />
              {cfg.label}
              <HelpCircle className="size-2.5 shrink-0 opacity-50" aria-hidden />
            </span>
          }
        />
        <TooltipContent className="max-w-xs text-left leading-relaxed">
          {cfg.tooltip}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}
