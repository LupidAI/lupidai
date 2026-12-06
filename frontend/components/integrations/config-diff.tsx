"use client"

/**
 * Hand-rolled config diff for the override-at-project UX.
 *
 * Scope: top-level keys + one level of nesting. Deeper structures
 * render as "object changed" without showing the inner delta —
 * documented limitation; safe to swap for a library later if customers
 * ask.
 *
 * Visual:
 *   - Unchanged keys: muted text.
 *   - Added keys (only in `after`): green + leading "+".
 *   - Removed keys (only in `before`): red + leading "-".
 *   - Changed keys: yellow; show before → after.
 */

import type { JSX } from "react"

type Json = unknown

function isObject(v: Json): v is Record<string, Json> {
  return typeof v === "object" && v !== null && !Array.isArray(v)
}

function stringify(v: Json): string {
  if (v === null || v === undefined) return String(v)
  if (typeof v === "string") return JSON.stringify(v)
  if (typeof v === "number" || typeof v === "boolean") return String(v)
  if (Array.isArray(v)) return JSON.stringify(v)
  return "[object]"
}

function diffEqual(a: Json, b: Json): boolean {
  if (a === b) return true
  if (isObject(a) && isObject(b)) {
    const ak = Object.keys(a).sort()
    const bk = Object.keys(b).sort()
    if (ak.length !== bk.length) return false
    if (ak.some((k, i) => k !== bk[i])) return false
    return ak.every((k) => diffEqual(a[k], b[k]))
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false
    return a.every((x, i) => diffEqual(x, b[i]))
  }
  return false
}

export interface ConfigDiffProps {
  before: Record<string, unknown> | null | undefined
  after: Record<string, unknown> | null | undefined
}

export function ConfigDiff({ before, after }: ConfigDiffProps) {
  const b = before ?? {}
  const a = after ?? {}
  const keys = Array.from(new Set([...Object.keys(b), ...Object.keys(a)]))
    .sort()

  if (keys.length === 0) {
    return (
      <p className="text-xs text-muted-foreground">
        No configuration on either side.
      </p>
    )
  }

  const rows: JSX.Element[] = []
  let hasChange = false
  for (const k of keys) {
    const inBefore = k in b
    const inAfter = k in a
    const bv = b[k]
    const av = a[k]

    if (inBefore && !inAfter) {
      hasChange = true
      rows.push(
        <DiffRow
          key={k}
          k={k}
          marker="-"
          value={stringify(bv)}
          tone="removed"
        />,
      )
      continue
    }
    if (!inBefore && inAfter) {
      hasChange = true
      rows.push(
        <DiffRow
          key={k}
          k={k}
          marker="+"
          value={stringify(av)}
          tone="added"
        />,
      )
      continue
    }
    if (diffEqual(bv, av)) {
      rows.push(
        <DiffRow
          key={k}
          k={k}
          marker=" "
          value={stringify(av)}
          tone="unchanged"
        />,
      )
      continue
    }
    // Changed.
    hasChange = true
    if (isObject(bv) && isObject(av)) {
      // One level of nesting: diff inner keys; bail on deeper.
      const innerKeys = Array.from(
        new Set([...Object.keys(bv), ...Object.keys(av)]),
      ).sort()
      const inner: JSX.Element[] = []
      for (const ik of innerKeys) {
        const ib = (bv as Record<string, unknown>)[ik]
        const ia = (av as Record<string, unknown>)[ik]
        if (diffEqual(ib, ia)) continue
        if (isObject(ib) || isObject(ia)) {
          inner.push(
            <DiffRow
              key={ik}
              k={ik}
              marker="~"
              value="(object changed)"
              tone="changed"
              indent
            />,
          )
        } else {
          inner.push(
            <DiffRow
              key={ik}
              k={ik}
              marker="~"
              value={`${stringify(ib)} → ${stringify(ia)}`}
              tone="changed"
              indent
            />,
          )
        }
      }
      rows.push(
        <div key={k}>
          <DiffRow k={k} marker="~" value="" tone="changed" />
          {inner}
        </div>,
      )
    } else {
      rows.push(
        <DiffRow
          key={k}
          k={k}
          marker="~"
          value={`${stringify(bv)} → ${stringify(av)}`}
          tone="changed"
        />,
      )
    }
  }

  return (
    <div className="space-y-0 rounded-md border bg-muted/30 p-3 font-mono text-xs">
      {hasChange ? (
        rows
      ) : (
        <p className="text-muted-foreground">No changes vs inherited.</p>
      )}
    </div>
  )
}

function DiffRow({
  k,
  marker,
  value,
  tone,
  indent,
}: {
  k: string
  marker: string
  value: string
  tone: "added" | "removed" | "changed" | "unchanged"
  indent?: boolean
}) {
  const toneCls =
    tone === "added"
      ? "text-emerald-600 dark:text-emerald-400"
      : tone === "removed"
      ? "text-red-600 dark:text-red-400"
      : tone === "changed"
      ? "text-amber-600 dark:text-amber-400"
      : "text-muted-foreground"
  return (
    <div className={`flex gap-2 ${indent ? "pl-4" : ""} ${toneCls}`}>
      <span className="select-none">{marker}</span>
      <span className="font-semibold">{k}:</span>
      <span className="break-all">{value}</span>
    </div>
  )
}
