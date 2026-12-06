"use client"

/**
 * Saved-view persistence for `<AuditDimensionFilter>`.
 *
 * v1 ships the localStorage fallback.
 * Storage key: `lupid.audit.saved-views:<tenant_id>:<user_email>` —
 * per-browser, per-operator, per-tenant. The Save-view button surfaces
 * the per-browser limitation in its `title` so operators aren't
 * surprised when views don't follow them across devices.
 *
 * The hook signature is designed so the storage backend can swap to
 * backend persistence without touching `<AuditDimensionFilter>`.
 */

import { useCallback, useEffect, useState } from "react"
import { useSession } from "next-auth/react"

import type { Chip, SavedView } from "@/components/audit/dimension-filter"

const STORAGE_PREFIX = "lupid.audit.saved-views"

function storageKey(tenantId: string | undefined, userEmail: string | undefined): string | null {
  if (!tenantId || !userEmail) return null
  return `${STORAGE_PREFIX}:${tenantId}:${userEmail}`
}

function isChipArray(value: unknown): value is Chip[] {
  if (!Array.isArray(value)) return false
  return value.every((c) => {
    if (!c || typeof c !== "object") return false
    const obj = c as Record<string, unknown>
    if (obj.kind === "bound") {
      return (
        typeof obj.key === "string" &&
        Array.isArray(obj.values) &&
        (obj.values as unknown[]).every((v) => typeof v === "string")
      )
    }
    if (obj.kind === "free") {
      return typeof obj.query === "string"
    }
    return false
  })
}

function loadFromStorage(key: string | null): SavedView[] {
  if (!key || typeof window === "undefined") return []
  try {
    const raw = window.localStorage.getItem(key)
    if (!raw) return []
    const parsed = JSON.parse(raw) as unknown
    if (!Array.isArray(parsed)) return []
    return parsed
      .map((row) => {
        if (!row || typeof row !== "object") return null
        const obj = row as Record<string, unknown>
        if (typeof obj.id !== "string" || typeof obj.name !== "string") {
          return null
        }
        if (!isChipArray(obj.chips)) return null
        return { id: obj.id, name: obj.name, chips: obj.chips }
      })
      .filter((v): v is SavedView => v !== null)
  } catch {
    return []
  }
}

function writeToStorage(key: string | null, views: SavedView[]): void {
  if (!key || typeof window === "undefined") return
  try {
    window.localStorage.setItem(key, JSON.stringify(views))
  } catch {
    // Quota / private-mode failures are swallowed — the in-memory copy
    // still reflects the operator's session.
  }
}

export interface UseAuditSavedViewsResult {
  savedViews: SavedView[]
  saveView: (name: string, chips: Chip[]) => SavedView | null
  deleteView: (id: string) => void
  /** Stable hint shown in the Save-view button's tooltip. */
  storageTooltip: string
}

export function useAuditSavedViews(): UseAuditSavedViewsResult {
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id
  const userEmail = session?.user?.email ?? undefined
  const key = storageKey(tenantId, userEmail)

  const [savedViews, setSavedViews] = useState<SavedView[]>([])

  // Hydrate from localStorage once the session resolves.
  useEffect(() => {
    setSavedViews(loadFromStorage(key))
  }, [key])

  const saveView = useCallback(
    (name: string, chips: Chip[]): SavedView | null => {
      const trimmed = name.trim()
      if (!trimmed || chips.length === 0) return null
      const next: SavedView = {
        id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
        name: trimmed,
        chips,
      }
      setSavedViews((prev) => {
        const merged = [...prev, next]
        writeToStorage(key, merged)
        return merged
      })
      return next
    },
    [key],
  )

  const deleteView = useCallback(
    (id: string): void => {
      setSavedViews((prev) => {
        const merged = prev.filter((v) => v.id !== id)
        writeToStorage(key, merged)
        return merged
      })
    },
    [key],
  )

  return {
    savedViews,
    saveView,
    deleteView,
    storageTooltip:
      "Saved views are stored per-browser (localStorage). Cross-device sync is on the roadmap.",
  }
}
