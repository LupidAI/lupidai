"use client"

/**
 * W4-T1 — "Also enforced": the guardrails that apply to this agent on top of
 * its Cedar policy, each linking to where it is managed.
 *
 *   - tenant governance (two-person approval, MCP tool fence)
 *   - prompt blocklist (count)
 *   - DLP (from the project's add-on state)
 *
 * Each query opts out of the global 403 boundary (`meta.accessDenied: "local"`)
 * and simply hides its chip when the operator can't read that setting, so a
 * project operator without tenant rights still gets the rest of the strip.
 */

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { ExternalLink, ShieldCheck } from "lucide-react"

import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { api } from "@/lib/api"
import { intentClasses, type Intent } from "@/lib/status"
import type { EffectiveAddonsResponse } from "@/lib/types"
import { cn } from "@/lib/utils"

interface ChipSpec {
  key: string
  label: string
  value: string
  intent: Intent
  href: string
}

function Chip({ chip }: { chip: ChipSpec }) {
  return (
    <Link
      href={chip.href}
      data-testid={`also-enforced-${chip.key}`}
      className={cn(
        "inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 text-meta font-medium transition-colors hover:underline underline-offset-2",
        intentClasses(chip.intent),
      )}
    >
      <span>{chip.label}</span>
      <span className="font-normal opacity-90">{chip.value}</span>
      <ExternalLink className="size-3 opacity-70" aria-hidden />
    </Link>
  )
}

/** The DLP-related add-on, if the project has one. */
function dlpAddon(addons: EffectiveAddonsResponse | undefined) {
  if (!addons?.addons) return null
  const key = Object.keys(addons.addons).find((k) => /dlp|pii/i.test(k))
  return key ? { key, state: addons.addons[key] } : null
}

function dlpValue(state: { enabled: boolean; config: Record<string, unknown> }): string {
  if (!state.enabled) return "Off"
  const raw = state.config?.action ?? state.config?.default_action ?? state.config?.mode
  if (typeof raw === "string" && raw.trim()) {
    const v = raw.trim().toLowerCase()
    return v.charAt(0).toUpperCase() + v.slice(1)
  }
  return "On"
}

export interface AlsoEnforcedStripProps {
  tenantId: string | null | undefined
  /** Project base path (`/workspaces/:ws/projects/:p`). */
  base: string
  effectiveAddons?: EffectiveAddonsResponse
  className?: string
}

export function AlsoEnforcedStrip({ tenantId, base, effectiveAddons, className }: AlsoEnforcedStripProps) {
  const settingsQ = useQuery({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId ?? ""),
    enabled: !!tenantId,
    retry: false,
    staleTime: 60_000,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const blocklistQ = useQuery({
    queryKey: ["tenant", "prompt-blocklist", "count"],
    queryFn: () => api.promptBlocklist.list(),
    retry: false,
    staleTime: 60_000,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })

  const chips: ChipSpec[] = []
  if (settingsQ.data) {
    const twoPerson = settingsQ.data.require_two_person ?? false
    const fence = settingsQ.data.effective_mcp_fence_enabled ?? settingsQ.data.mcp_fence_enabled ?? false
    chips.push({
      key: "two-person",
      label: "Two-person approval",
      value: twoPerson ? "On" : "Off",
      intent: twoPerson ? "ok" : "neutral",
      href: "/tenant/settings/governance",
    })
    chips.push({
      key: "mcp-fence",
      label: "MCP tool fence",
      value: fence ? "On" : "Off",
      intent: fence ? "ok" : "neutral",
      href: "/tenant/settings/governance",
    })
  }
  if (blocklistQ.data) {
    const n = blocklistQ.data.entries?.length ?? 0
    chips.push({
      key: "prompt-blocklist",
      label: "Prompt blocklist",
      value: n === 1 ? "1 entry" : `${n} entries`,
      intent: n > 0 ? "ok" : "neutral",
      href: "/tenant/settings/prompt-blocklist",
    })
  }
  const dlp = dlpAddon(effectiveAddons)
  if (dlp) {
    chips.push({
      key: "dlp",
      label: "DLP",
      value: dlpValue(dlp.state),
      intent: dlp.state.enabled ? "ok" : "neutral",
      href: `${base}/integrations`,
    })
  }

  if (chips.length === 0) return null

  return (
    <div
      data-testid="also-enforced-strip"
      className={cn("flex flex-wrap items-center gap-2 text-meta text-fg-secondary", className)}
    >
      <span className="inline-flex items-center gap-1.5">
        <ShieldCheck className="size-3.5 text-fg-tertiary" aria-hidden />
        Also enforced
      </span>
      {chips.map((c) => (
        <Chip key={c.key} chip={c} />
      ))}
    </div>
  )
}
