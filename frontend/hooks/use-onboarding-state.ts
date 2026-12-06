"use client"

/**
 * Local persistence of the operator's onboarding banner state.
 *
 * Server-side storage is deferred; this uses `localStorage` (per-browser).
 * The backing store can be swapped later without changing this hook's API.
 *
 * Values:
 *   - `null`              → no state recorded yet (treat as "fresh signup")
 *   - "project"           → step 1: create your first project
 *   - "agent"             → step 2: onboard your agent
 *   - "recommendations"   → step 3: configure recommended integrations
 *   - "done"              → onboarding completed
 *   - "dismissed"         → operator clicked Skip; banner stays hidden
 *                            until `clear()` runs (via `/onboarding`
 *                            resume route)
 *
 * The `"recommendations"` value is returned by `useInferredOnboardingStep`
 * when the agent is onboarded but no project-scope addon has been configured
 * by the operator.
 */

import { useCallback, useEffect, useState } from "react"

export type OnboardingStep =
  | "project"
  | "agent"
  | "recommendations"
  | "done"
  | "dismissed"

const KEY = "lupid.onboarding.state"

function readStored(): OnboardingStep | null {
  if (typeof window === "undefined") return null
  const v = window.localStorage.getItem(KEY)
  if (
    v === "project" ||
    v === "agent" ||
    v === "recommendations" ||
    v === "done" ||
    v === "dismissed"
  ) {
    return v
  }
  return null
}

export interface UseOnboardingStateResult {
  stored: OnboardingStep | null
  advance: (to: OnboardingStep) => void
  dismiss: () => void
  clear: () => void
  /** `true` once the `useEffect` mount has run and SSR/CSR are in sync. */
  hydrated: boolean
}

export function useOnboardingState(): UseOnboardingStateResult {
  const [stored, setStored] = useState<OnboardingStep | null>(null)
  const [hydrated, setHydrated] = useState(false)

  useEffect(() => {
    setStored(readStored())
    setHydrated(true)
  }, [])

  const advance = useCallback((to: OnboardingStep) => {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(KEY, to)
    }
    setStored(to)
  }, [])

  const dismiss = useCallback(() => {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(KEY, "dismissed")
    }
    setStored("dismissed")
  }, [])

  const clear = useCallback(() => {
    if (typeof window !== "undefined") {
      window.localStorage.removeItem(KEY)
    }
    setStored(null)
  }, [])

  return { stored, advance, dismiss, clear, hydrated }
}
