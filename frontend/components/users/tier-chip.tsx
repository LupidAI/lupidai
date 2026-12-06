/**
 * TierChip — small chip rendering a tenant-defined end-user tier (e.g.
 * no-login / free / individual / pro). Tier values are arbitrary strings
 * defined per-tenant, so the color scale is keyed off a normalized,
 * lowercased value with a deterministic fallback hash for unknown labels.
 *
 * Styling mirrors the trust-level chip pattern in `recent-users-panel.tsx`
 * and `user-drawer.tsx` (bordered, mono, uppercase, tinted). NULL/unset
 * renders an em-dash so the operator can tell "unset" from "tier=free".
 */

import { cn } from "@/lib/utils"

// Common well-known tiers get a deliberate, ascending color scale
// (free → cool/neutral, paid → warm/emphasis). Unknown tenant-defined
// values fall through to a stable hashed palette so two distinct tiers
// don't collide on the same tint.
const KNOWN_TIERS: Record<string, string> = {
  "no-login": "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/30",
  no_login: "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/30",
  anonymous: "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/30",
  free: "bg-slate-500/10 text-slate-700 dark:text-slate-300 border-slate-500/30",
  individual: "bg-sky-500/10 text-sky-700 dark:text-sky-400 border-sky-500/30",
  starter: "bg-sky-500/10 text-sky-700 dark:text-sky-400 border-sky-500/30",
  pro: "bg-violet-500/10 text-violet-700 dark:text-violet-400 border-violet-500/30",
  paying: "bg-violet-500/10 text-violet-700 dark:text-violet-400 border-violet-500/30",
  enterprise: "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30",
  scale: "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30",
}

// DS-5: Copper-Forge-safe hashed fallback for unknown tenant-defined tiers.
// The former palette (teal / lime / fuchsia / rose / indigo) was a neon
// rainbow that clashed with the warm Copper-Forge DNA. This subset stays in
// the warm-neutral + copper/amber range with one restrained cool anchor (sky)
// and one warm-red (rose) for hue separation, and carries dark overrides on
// every entry so tiers read as an intentional scale in both modes.
const FALLBACK_PALETTE = [
  "bg-stone-500/10 text-stone-700 dark:text-stone-300 border-stone-500/30",
  "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30",
  "bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-500/30",
  "bg-sky-500/10 text-sky-700 dark:text-sky-400 border-sky-500/30",
  "bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/30",
]

const UNSET_CLASS = "bg-muted/40 text-muted-foreground border-border"

export function tierBadgeClass(tier: string | null | undefined): string {
  if (!tier) return UNSET_CLASS
  const key = tier.trim().toLowerCase()
  if (!key) return UNSET_CLASS
  if (KNOWN_TIERS[key]) return KNOWN_TIERS[key]
  // Stable hash → deterministic palette slot for unknown tenant tiers.
  let hash = 0
  for (let i = 0; i < key.length; i++) {
    hash = (hash * 31 + key.charCodeAt(i)) | 0
  }
  const idx = Math.abs(hash) % FALLBACK_PALETTE.length
  return FALLBACK_PALETTE[idx]
}

interface TierChipProps {
  tier: string | null | undefined
  /** Optional provenance, rendered as a `title` tooltip when present. */
  source?: string | null
  className?: string
}

export function TierChip({ tier, source, className }: TierChipProps) {
  const hasTier = !!(tier && tier.trim())
  return (
    <span
      data-testid="user-tier-chip"
      title={hasTier && source ? `tier source: ${source}` : undefined}
      className={cn(
        "shrink-0 inline-block px-1.5 py-0.5 text-eyebrow uppercase tracking-[0.04em] border rounded",
        tierBadgeClass(tier),
        className,
      )}
    >
      {hasTier ? tier : "—"}
    </span>
  )
}
