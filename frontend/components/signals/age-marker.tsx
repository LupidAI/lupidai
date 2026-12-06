import { useEffect, useState } from "react"
import { Clock } from "lucide-react"
import { cn } from "@/lib/utils"
import type { SignalTier } from "./sev-indicator"

// Stale / overdue indicator. Renders nothing if the event is within the
// "fresh" window for its tier. Mirrors the SDK alerts page's AgeMarker.
export function AgeMarker({
  ts,
  tier,
}: {
  ts: string | Date
  tier: SignalTier
}) {
  const tsMs = typeof ts === "string" ? new Date(ts).getTime() : ts.getTime()
  const [ageMs, setAgeMs] = useState(() => Date.now() - tsMs)

  useEffect(() => {
    const id = setInterval(() => setAgeMs(Date.now() - tsMs), 60_000)
    return () => clearInterval(id)
  }, [tsMs])

  const staleAt   = tier === "alert" ? 30 * 60_000   : 2 * 3_600_000
  const overdueAt = tier === "alert" ? 2 * 3_600_000 : 8 * 3_600_000
  if (ageMs < staleAt) return null

  const h = Math.floor(ageMs / 3_600_000)
  const m = Math.floor((ageMs % 3_600_000) / 60_000)
  const label = h >= 1 ? `${h}h` : `${m}m`
  const isOverdue = ageMs >= overdueAt

  return (
    <span
      className={cn(
        "inline-flex items-center gap-0.5 text-body font-mono shrink-0 tabular-nums",
        isOverdue ? "text-rose-500/60" : "text-amber-500/50",
      )}
    >
      <Clock className="h-2 w-2" />
      {label}
    </span>
  )
}

// Hook + helper for the "10s / 4m / 2h / 3d" relative-time pattern the
// SDK alerts page uses inline. Self-updates on a cadence proportional
// to the age (10s when fresh, 30s within the hour, 60s after that).
export function relLabel(ts: string | Date | number): string {
  const tsMs = typeof ts === "number"
    ? ts
    : typeof ts === "string"
      ? new Date(ts).getTime()
      : ts.getTime()
  const ms = Date.now() - tsMs
  if (ms < 10_000)     return "just now"
  if (ms < 60_000)     return `${Math.floor(ms / 1_000)}s`
  if (ms < 3_600_000)  return `${Math.floor(ms / 60_000)}m`
  if (ms < 86_400_000) return `${Math.floor(ms / 3_600_000)}h`
  return `${Math.floor(ms / 86_400_000)}d`
}

export function useRelTime(ts: string | Date): string {
  const tsMs = typeof ts === "string" ? new Date(ts).getTime() : ts.getTime()
  const [lbl, setLbl] = useState(() => relLabel(tsMs))
  useEffect(() => {
    const ms  = Date.now() - tsMs
    const ivl = ms < 60_000 ? 10_000 : ms < 3_600_000 ? 30_000 : 60_000
    const id  = setInterval(() => setLbl(relLabel(tsMs)), ivl)
    return () => clearInterval(id)
  }, [tsMs])
  return lbl
}
