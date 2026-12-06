"use client"
/**
 * useTz — timezone toggle hook for the audit log.
 * Persists mode to localStorage.
 * Returns { mode, toggle, tz, setTz, tzMode } for broad compatibility.
 */
import { useState, useCallback } from "react"
import type { TzMode } from "@/lib/time"

interface UseTzResult {
  /** Current timezone mode. */
  mode: TzMode
  /** Toggle between "local" and "utc". */
  toggle: () => void
  /** Alias for `mode` — satisfies callers expecting `tz`. */
  tz: TzMode
  /** Alias for `toggle` — satisfies callers expecting `setTz`. */
  setTz: () => void
  /** Alias for `mode` — satisfies callers expecting `tzMode`. */
  tzMode: TzMode
}

const STORAGE_KEY = "agentum:audit:tzMode"

export function useTz(): UseTzResult {
  const [mode, setMode] = useState<TzMode>(() => {
    if (typeof window === "undefined") return "local"
    const stored = localStorage.getItem(STORAGE_KEY)
    return stored === "utc" ? "utc" : "local"
  })

  const toggle = useCallback(() => {
    setMode(prev => {
      const next: TzMode = prev === "local" ? "utc" : "local"
      if (typeof window !== "undefined") {
        localStorage.setItem(STORAGE_KEY, next)
      }
      return next
    })
  }, [])

  return { mode, toggle, tz: mode, setTz: toggle, tzMode: mode }
}
