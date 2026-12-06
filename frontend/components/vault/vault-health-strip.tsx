"use client"

/**
 * VaultHealthStrip — compact 48px horizontal strip showing vault posture at a glance.
 * Shows credential count, active leases, expiring soon, and revoked today.
 */

import type { LeaseRecord } from "@/lib/types"

interface VaultHealthStripProps {
  leases: LeaseRecord[]
  now: Date
  isLoading: boolean
}

function Dot({ color }: { color: "green" | "amber" | "red" | "muted" }) {
  const colorMap = {
    green: "bg-teal-400",
    amber: "bg-amber-400",
    red: "bg-rose-400",
    muted: "bg-muted-foreground/40",
  }
  return (
    <span
      className={`inline-block w-1.5 h-1.5 rounded-full shrink-0 ${colorMap[color]}`}
      aria-hidden="true"
    />
  )
}

function Divider() {
  return <div className="h-4 w-px bg-border/40 shrink-0" aria-hidden="true" />
}

function Stat({
  dot,
  value,
  label,
}: {
  dot?: "green" | "amber" | "red" | "muted"
  value: string | number
  label: string
}) {
  return (
    <div className="flex items-center gap-1.5">
      {dot && <Dot color={dot} />}
      <span className="text-body font-mono tabular-nums text-fg-secondary">{value}</span>
      <span className="text-body text-muted-foreground">{label}</span>
    </div>
  )
}

export function VaultHealthStrip({ leases, now, isLoading }: VaultHealthStripProps) {
  const nowMs = now.getTime()
  const oneHourMs = 60 * 60 * 1000
  const startOfDay = new Date(now)
  startOfDay.setHours(0, 0, 0, 0)

  const uniqueServices = new Set(leases.map((l) => l.service_name)).size
  const activeLeases = leases.filter(
    (l) => l.status === "active" && new Date(l.expires_at).getTime() > nowMs
  )
  const expiringSoon = activeLeases.filter(
    (l) => new Date(l.expires_at).getTime() - nowMs < oneHourMs
  )
  const revokedToday = leases.filter(
    (l) =>
      l.status === "revoked" &&
      new Date(l.issued_at).getTime() >= startOfDay.getTime()
  )

  return (
    <div
      data-testid="vault-health-strip"
      className="h-12 flex items-center px-6 gap-4 border-b border-border bg-black/20 dark:bg-white/5 backdrop-blur-sm shrink-0"
      aria-label="Vault health summary"
    >
      {isLoading ? (
        <div className="flex items-center gap-1.5">
          <div className="h-2 w-16 bg-muted/60 rounded animate-pulse" />
          <div className="h-2 w-20 bg-muted/60 rounded animate-pulse ml-2" />
        </div>
      ) : (
        <>
          <Stat dot="green" value={uniqueServices} label="services" />
          <Divider />
          <Stat dot="green" value={activeLeases.length} label="active leases" />
          {expiringSoon.length > 0 && (
            <>
              <Divider />
              <Stat dot="amber" value={expiringSoon.length} label="expiring <1h" />
            </>
          )}
          {revokedToday.length > 0 && (
            <>
              <Divider />
              <Stat value={revokedToday.length} label="revoked today" />
            </>
          )}
        </>
      )}

      {/* Right-side spacer — reserved for refresh indicator if needed */}
      <div className="flex-1" />
      {!isLoading && (
        <span className="text-body text-fg-tertiary hidden sm:block" title={now.toLocaleString()}>
          {now.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
        </span>
      )}
    </div>
  )
}
