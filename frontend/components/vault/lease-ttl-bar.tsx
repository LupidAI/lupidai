"use client"

/**
 * LeaseTtlBar — visual TTL progress bar for a credential lease.
 * Shows remaining time as a gradient bar and human-readable text.
 */

import { isNonExpiringLease } from "./lease-utils"

interface LeaseTtlBarProps {
  expiresAt: string
  issuedAt: string
  status: string
  now?: Date
  leaseId?: string
  className?: string
}

// The bar tone is driven by pct alone; this function returns a label only.
function formatTimeRemaining(ms: number): { label: string } {
  if (ms <= 0) return { label: "expired" }
  const totalSecs = Math.floor(ms / 1000)
  const mins = Math.floor(totalSecs / 60)
  const hrs = Math.floor(mins / 60)
  const days = Math.floor(hrs / 24)

  if (days > 0) return { label: `${days}d ${hrs % 24}h` }
  if (hrs > 0) return { label: `${hrs}h ${mins % 60}m` }
  if (mins >= 1) return { label: `${mins}m` }
  return { label: "<1m" }
}

export function LeaseTtlBar({
  expiresAt,
  issuedAt,
  status,
  now = new Date(),
  leaseId,
  className,
}: LeaseTtlBarProps) {
  const expiresMs = new Date(expiresAt).getTime()
  const issuedMs = new Date(issuedAt).getTime()
  const nowMs = now.getTime()

  const totalMs = expiresMs - issuedMs
  const remainingMs = expiresMs - nowMs
  const pct = totalMs > 0 ? Math.max(0, Math.min(100, (remainingMs / totalMs) * 100)) : 0

  const isRevoked = status === "revoked"
  const isExpired = status === "expired" || (status !== "revoked" && remainingMs <= 0)
  const isActive = !isRevoked && !isExpired

  const { label } = formatTimeRemaining(remainingMs)

  const testId = leaseId ? `ttl-bar-${leaseId}` : undefined

  // Non-expiring lease: no countdown — show a full bar + "Never expires".
  // (A revoked/expired non-expiring lease still falls through to those branches.)
  if (isActive && isNonExpiringLease(expiresAt)) {
    return (
      <div
        data-testid={testId}
        className={`flex items-center gap-2 ${className ?? ""}`}
        title="Non-expiring lease — never auto-expires; revoke to stop"
      >
        <div className="flex-1 h-1 rounded-full overflow-hidden bg-teal-400/20">
          <div
            className="h-full w-full"
            style={{ background: "linear-gradient(90deg, hsl(166 60% 45%), hsl(166 60% 55%))" }}
          />
        </div>
        <span className="text-meta font-mono text-teal-400 whitespace-nowrap shrink-0">
          Never expires
        </span>
      </div>
    )
  }

  if (isRevoked) {
    return (
      <div
        data-testid={testId}
        className={`flex items-center gap-2 ${className ?? ""}`}
        title="Lease revoked"
      >
        <div className="flex-1 h-1 rounded-full overflow-hidden">
          <div
            className="h-full w-full rounded-full"
            style={{
              backgroundImage:
                "repeating-linear-gradient(135deg, hsl(0 0% 40% / 0.4) 0px, hsl(0 0% 40% / 0.4) 3px, transparent 3px, transparent 6px)",
            }}
          />
        </div>
        <span className="text-body tabular-nums text-muted-foreground whitespace-nowrap shrink-0">
          revoked
        </span>
      </div>
    )
  }

  if (isExpired) {
    return (
      <div
        data-testid={testId}
        className={`flex items-center gap-2 ${className ?? ""}`}
        title="Lease expired"
      >
        <div className="flex-1 h-1 rounded-full bg-muted" />
        <span className="text-body tabular-nums text-muted-foreground whitespace-nowrap shrink-0">
          expired
        </span>
      </div>
    )
  }

  // A TTL bar is an operator dial, not a marketing progress widget. No
  // gradient (the value is single-dimensional — current %), no
  // rounded-full (boxy register), no pulse unless the value is actively
  // changing (animated chrome on a static value is fidget noise).
  //
  // Tone tiers:
  //   pct > 25%      emerald — healthy lease
  //   pct ≤ 25%      amber   — getting close, operator should plan rotation
  //   pct ≤ 10%      rose    — about to expire, action recommended
  let fillTone: string
  let textColor: string
  if (pct > 25) {
    fillTone = "bg-emerald-500/85"
    textColor = "text-muted-foreground"
  } else if (pct > 10) {
    fillTone = "bg-amber-500/85"
    textColor = "text-amber-700 dark:text-amber-400"
  } else {
    fillTone = "bg-rose-500/85"
    textColor = "text-rose-700 dark:text-rose-400"
  }

  return (
    <div
      data-testid={testId}
      className={`flex items-center gap-2 ${className ?? ""}`}
      title={`Expires at ${new Date(expiresAt).toLocaleString()}`}
    >
      <div className="flex-1 h-1 bg-muted/40 overflow-hidden">
        {isActive && (
          <div
            className={`h-full ${fillTone} transition-[width] duration-1000`}
            style={{ width: `${pct}%` }}
          />
        )}
      </div>
      <span className={`text-body font-mono tabular-nums whitespace-nowrap shrink-0 ${textColor}`}>
        {label}
      </span>
    </div>
  )
}
