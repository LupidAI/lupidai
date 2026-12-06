"use client"

/**
 * Deep-amber observe-mode banner.
 *
 * Renders on every project-nested page (mounted once in
 * `app/(dashboard)/workspaces/[ws]/projects/[p]/layout.tsx`) when the
 * project's active revision bundle is in state `policy_not_yet_declared`.
 * Returns `null` on the happy path, so it costs nothing when the project
 * has a live policy.
 *
 * Dismiss semantics:
 *   - Click X → `sessionStorage.setItem("lupid.observe-banner.dismissed:<project_id>", "1")`.
 *   - Banner stays hidden for that browser session.
 *   - Returns on hard refresh (intentional — operators cannot permanently
 *     muzzle this warning across sessions).
 *   - Key is per-project so dismissing on Project A does NOT silence the
 *     banner on Project B.
 */

import { useState } from "react"
import { Eye, X } from "lucide-react"
import Link from "next/link"

import { useObserveMode } from "@/hooks/use-observe-mode"

interface Props {
  ws: string
  project: string
}

function readDismissed(storageKey: string): boolean {
  if (typeof window === "undefined") return false
  try {
    return window.sessionStorage.getItem(storageKey) === "1"
  } catch {
    return false
  }
}

export function ObserveModeBanner({ ws, project }: Props) {
  const { observeMode, loading } = useObserveMode(ws, project)
  const storageKey = `lupid.observe-banner.dismissed:${project}`
  const [dismissed, setDismissed] = useState<boolean>(() =>
    readDismissed(storageKey),
  )

  if (loading || !observeMode || dismissed) return null

  function dismiss() {
    try {
      window.sessionStorage.setItem(storageKey, "1")
    } catch {
      // sessionStorage may be unavailable (private mode, quota); fall back
      // to in-memory dismissal for this mount.
    }
    setDismissed(true)
  }

  return (
    <div
      role="status"
      data-testid="observe-mode-banner"
      className="flex items-center gap-3 border-b border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300 px-4 py-2"
    >
      <Eye className="size-4 shrink-0" aria-hidden="true" />
      <p className="text-sm flex-1">
        <strong className="font-medium">
          This agent is running in observe mode
        </strong>
        {" "}— calls are logged but not enforced. Publish a revision to enable policy.
      </p>
      <Link
        href="/docs/observe-mode"
        data-testid="observe-mode-banner-docs"
        className="text-xs underline-offset-2 hover:underline"
      >
        Why am I seeing this?
      </Link>
      <button
        type="button"
        aria-label="Dismiss observe-mode banner"
        data-testid="observe-mode-banner-dismiss"
        onClick={dismiss}
        className="rounded p-1 hover:bg-amber-500/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/40"
      >
        <X className="size-4" aria-hidden="true" />
      </button>
    </div>
  )
}
