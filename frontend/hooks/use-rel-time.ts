"use client"
/**
 * useRelTime — auto-refreshing compact relative-age label.
 *
 * Re-evaluates `relLabel(ts)` on a cadence that matches the precision the
 * label can express: every 10s while the value reads in seconds, every 30s
 * while it reads in minutes, every 60s otherwise.
 *
 * Lives in `hooks/` (and not `lib/format.ts`) because it owns React
 * state + an interval — pure formatters stay pure.
 */
import { useEffect, useState } from "react"

import { relLabel } from "@/lib/format"

export function useRelTime(ts: string | number | Date): string {
  const [lbl, setLbl] = useState(() => relLabel(ts))
  useEffect(() => {
    const ms = Date.now() - new Date(ts).getTime()
    const ivl = ms < 60_000 ? 10_000 : ms < 3_600_000 ? 30_000 : 60_000
    const id = setInterval(() => setLbl(relLabel(ts)), ivl)
    return () => clearInterval(id)
  }, [ts])
  return lbl
}
