"use client"
/**
 * useComfortMode — persisted accessibility preference.
 *
 * When enabled:
 *  - All type-scale CSS vars scale up ~15% via --comfort-scale multiplier
 *  - Background shifts warmer/softer (less harsh contrast)
 *  - Animations disabled (motion-sensitive users)
 *  - Row stripe alternation softened
 *  - Line-height increased for easier reading
 *
 * Preference stored in localStorage under "lupid-comfort-mode".
 * Applied as data-comfort="true" on <html> — mirrors next-themes pattern
 * so CSS [data-comfort] selectors respond instantly with zero re-render flash.
 */

import { useCallback, useEffect, useState } from "react"

const STORAGE_KEY = "lupid-comfort-mode"
const HTML_ATTR   = "data-comfort"

function readPref(): boolean {
  if (typeof window === "undefined") return false
  return localStorage.getItem(STORAGE_KEY) === "true"
}

function applyPref(enabled: boolean) {
  const html = document.documentElement
  if (enabled) {
    html.setAttribute(HTML_ATTR, "true")
  } else {
    html.removeAttribute(HTML_ATTR)
  }
}

export function useComfortMode() {
  const [enabled, setEnabled] = useState<boolean>(false)

  // Hydrate from localStorage on mount
  useEffect(() => {
    const pref = readPref()
    setEnabled(pref)
    applyPref(pref)
  }, [])

  const toggle = useCallback(() => {
    setEnabled(prev => {
      const next = !prev
      localStorage.setItem(STORAGE_KEY, String(next))
      applyPref(next)
      return next
    })
  }, [])

  return { enabled, toggle }
}
