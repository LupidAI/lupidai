/**
 * Pure nav resolver (UX plan §5 "Nav config", W2-T1).
 *
 * `resolveNav(scope, ctx)` turns the static config in `lib/nav/config.ts`
 * into concrete hrefs plus a per-item state:
 *
 *   - **hidden**   — wrong project kind, missing RBAC action, or role below `minRole`.
 *   - **disabled** — the item's add-on is off. Principle 10: unavailable
 *                    features are shown with how to enable them, never
 *                    silently hidden. `disabledReason` + `enableHref` say how.
 *   - **visible**  — everything else.
 *
 * `activeItem(pathname, sections)` finds the destination the current URL
 * belongs to by the longest segment-bounded prefix over every item's
 * `href`, `match` patterns and children.
 *
 * No React, no hooks: renderers (sidebar, sub-tabs, palette, chords,
 * crumbs) call these with data from their own hooks.
 */

import type { Action } from "@/lib/actions"
import type { DashboardRole } from "@/lib/types"

import { NAV_ADDON_LABELS, NAV_BY_SCOPE, TASK_ACTIONS } from "./config"
import type {
  ActiveNavMatch,
  NavHrefCtx,
  NavItem,
  NavItemState,
  NavMinRole,
  NavResolveCtx,
  NavScope,
  NavSection,
  ResolvedNavItem,
  ResolvedNavSection,
  TaskAction,
} from "./types"

// ── Gates ─────────────────────────────────────────────────────────────────

/** Whether `role` meets the `minRole` floor. */
export function meetsMinRole(
  role: DashboardRole | null | undefined,
  minRole: NavMinRole | undefined,
): boolean {
  if (!minRole) return true
  if (!role) return false
  if (minRole === "superadmin") return role === "superadmin"
  return role === "superadmin" || role === "owner" || role === "admin"
}

function kindAllowed(
  allowedKinds: NavItem["allowedKinds"],
  kind: NavResolveCtx["kind"],
): boolean {
  if (!allowedKinds || allowedKinds.length === 0) return true
  // Unknown kind (project still loading): hide rather than guess.
  if (!kind) return false
  return allowedKinds.includes(kind)
}

function actionAllowed(
  action: Action | undefined,
  actions: NavResolveCtx["actions"],
): boolean {
  if (!action) return true
  // Unknown (still loading, or the effective-actions query errored): fail
  // closed and hide. This matches the pre-overhaul tab strips, which wrapped
  // each tab in <ActionGate fallback="hide"> — ActionGate draws its loading
  // state as `visibility: hidden`, so an unresolved gate was never seen,
  // clicked or focused. Only items that carry an `action` are affected;
  // tenant / settings / shell items gate on `minRole` alone.
  if (actions === undefined) return false
  return actions.has(action)
}

/** `undefined` = unknown (still loading) → treated as on. */
function addonEnabled(
  addon: string | undefined,
  effectiveAddons: NavResolveCtx["effectiveAddons"],
): boolean {
  if (!addon) return true
  if (!effectiveAddons) return true
  return effectiveAddons.addons[addon]?.enabled === true
}

/** Display name for an add-on in "Turn on the … add-on". */
export function addonLabel(addon: string): string {
  const known = NAV_ADDON_LABELS[addon]
  if (known) return known
  const last = addon.split(".").filter(Boolean).pop() ?? addon
  return last.charAt(0).toUpperCase() + last.slice(1).replace(/[_-]+/g, " ")
}

/** Where an add-on is turned on for this scope. */
function enableHrefFor(scope: NavScope, hrefCtx: NavHrefCtx): string {
  if (scope === "project") {
    return `/workspaces/${hrefCtx.ws}/projects/${hrefCtx.p}/integrations`
  }
  if (scope === "workspace") return `/workspaces/${hrefCtx.ws}/addons`
  return "/tenant/settings"
}

const STATE_RANK: Record<NavItemState, number> = { visible: 0, disabled: 1, hidden: 2 }

// ── resolveNav ────────────────────────────────────────────────────────────

function hrefCtxFor(ctx: NavResolveCtx): NavHrefCtx {
  return { ws: ctx.ws ?? "", p: ctx.p ?? "" }
}

function resolveItem(
  item: NavItem,
  scope: NavScope,
  ctx: NavResolveCtx,
  hrefCtx: NavHrefCtx,
  inherited: Pick<ResolvedNavItem, "state" | "disabledReason" | "enableHref">,
): ResolvedNavItem {
  let state: NavItemState = inherited.state
  let disabledReason = inherited.disabledReason
  let enableHref = inherited.enableHref

  const own: NavItemState = !kindAllowed(item.allowedKinds, ctx.kind) ||
    !actionAllowed(item.action, ctx.actions) ||
    !meetsMinRole(ctx.role, item.minRole)
    ? "hidden"
    : !addonEnabled(item.requiresAddon, ctx.effectiveAddons)
      ? "disabled"
      : "visible"

  if (STATE_RANK[own] > STATE_RANK[state]) {
    state = own
    if (own === "disabled" && item.requiresAddon) {
      disabledReason = `Turn on the ${addonLabel(item.requiresAddon)} add-on`
      enableHref = enableHrefFor(scope, hrefCtx)
    }
  }
  if (state !== "disabled") {
    disabledReason = undefined
    enableHref = undefined
  }

  const children = (item.children ?? []).map((child) =>
    resolveItem(child, scope, ctx, hrefCtx, { state, disabledReason, enableHref }),
  )

  let href = item.href(hrefCtx)
  if (children.length > 0) {
    const reachable = children.filter((c) => c.state !== "hidden")
    if (reachable.length === 0) {
      // A parent is only as reachable as its sub-tabs.
      state = "hidden"
      disabledReason = undefined
      enableHref = undefined
    } else {
      const ownPath = stripQuery(href)
      if (!reachable.some((c) => stripQuery(c.href) === ownPath)) {
        href = reachable[0].href
      }
    }
  }

  const resolved: ResolvedNavItem = { id: item.id, item, href, state, children }
  if (disabledReason) resolved.disabledReason = disabledReason
  if (enableHref) resolved.enableHref = enableHref
  return resolved
}

/**
 * Resolve a scope's nav into concrete hrefs and states. Hidden items are
 * kept in the output (state `"hidden"`) so callers can reason about them;
 * use `visibleNavItems()` for render lists.
 *
 * Workspace scope needs `ctx.ws`; project scope needs `ctx.ws` and `ctx.p`.
 * Without them the result is empty (there is nothing to link to).
 */
export function resolveNav(scope: NavScope, ctx: NavResolveCtx): ResolvedNavSection[] {
  if ((scope === "workspace" || scope === "project") && !ctx.ws) return []
  if (scope === "project" && !ctx.p) return []
  const sections: ReadonlyArray<NavSection> = NAV_BY_SCOPE[scope]
  const hrefCtx = hrefCtxFor(ctx)
  return sections.map((section) => {
    const out: ResolvedNavSection = {
      id: section.id,
      items: section.items.map((item) =>
        resolveItem(item, scope, ctx, hrefCtx, { state: "visible" }),
      ),
    }
    if (section.label) out.label = section.label
    if (section.dynamic) out.dynamic = section.dynamic
    return out
  })
}

/** Top-level items that are not hidden (visible + disabled), in config order. */
export function visibleNavItems(sections: ReadonlyArray<ResolvedNavSection>): ResolvedNavItem[] {
  return sections.flatMap((s) => s.items.filter((i) => i.state !== "hidden"))
}

/** Every item and child (depth-first), optionally including hidden ones. */
export function flattenNav(
  sections: ReadonlyArray<ResolvedNavSection>,
  opts: { includeHidden?: boolean } = {},
): ResolvedNavItem[] {
  const out: ResolvedNavItem[] = []
  const walk = (items: ReadonlyArray<ResolvedNavItem>) => {
    for (const i of items) {
      if (!opts.includeHidden && i.state === "hidden") continue
      out.push(i)
      walk(i.children)
    }
  }
  for (const s of sections) walk(s.items)
  return out
}

/**
 * The visible destination bound to a `G · <key>` chord in these sections,
 * or `null` when no visible item carries it (the chord then does nothing).
 */
export function chordTarget(
  sections: ReadonlyArray<ResolvedNavSection>,
  key: string,
): ResolvedNavItem | null {
  const k = key.toLowerCase()
  return flattenNav(sections).find((i) => i.state === "visible" && i.item.chord === k) ?? null
}

// ── Matching ──────────────────────────────────────────────────────────────

function stripQuery(href: string): string {
  const cut = href.search(/[?#]/)
  return cut === -1 ? href : href.slice(0, cut)
}

/** Normalise a pathname: drop query/hash and trailing slashes. */
export function normalizePath(pathname: string): string {
  const p = stripQuery(pathname).replace(/\/+$/, "")
  return p === "" ? "/" : p
}

function interpolate(pattern: string, hrefCtx: NavHrefCtx): string {
  return pattern.replace(/:ws(?=\/|$)/g, hrefCtx.ws).replace(/:p(?=\/|$)/g, hrefCtx.p)
}

/** Length of `target` when `path` is it or nested under it, else -1. */
function prefixScore(path: string, target: string, exact: boolean): number {
  const t = normalizePath(target)
  if (path === t) return t.length
  if (exact) return -1
  if (t === "/") return -1
  return path.startsWith(t + "/") ? t.length : -1
}

/** Best score of an item's own href + match patterns (children excluded). */
function ownScore(item: ResolvedNavItem, path: string, hrefCtx: NavHrefCtx): number {
  let best = prefixScore(path, item.item.href(hrefCtx), item.item.exact === true)
  for (const m of item.item.match ?? []) {
    best = Math.max(best, prefixScore(path, interpolate(m, hrefCtx), false))
  }
  return best
}

function hrefCtxFromPath(path: string): NavHrefCtx {
  const m = path.match(/^\/workspaces\/([^/]+)(?:\/projects\/([^/]+))?/)
  return { ws: m?.[1] ?? "", p: m?.[2] ?? "" }
}

function bestChild(
  item: ResolvedNavItem,
  path: string,
  hrefCtx: NavHrefCtx,
  includeHidden: boolean,
): { child: ResolvedNavItem; score: number } | null {
  let best: { child: ResolvedNavItem; score: number } | null = null
  for (const child of item.children) {
    if (!includeHidden && child.state === "hidden") continue
    const score = ownScore(child, path, hrefCtx)
    if (score >= 0 && (!best || score > best.score)) best = { child, score }
  }
  return best
}

/**
 * The destination `pathname` belongs to: the item (and sub-tab) whose
 * `href`, `match` patterns or children's hrefs are the longest
 * segment-bounded prefix of it. Hidden items are skipped unless
 * `includeHidden` is set (the route-coverage test uses that).
 *
 * `/policies/builder` → Policies + Guided builder; `/devices/<id>` → Devices.
 */
export function activeItem(
  pathname: string,
  sections: ReadonlyArray<ResolvedNavSection>,
  opts: { includeHidden?: boolean } = {},
): ActiveNavMatch | null {
  const includeHidden = opts.includeHidden === true
  const path = normalizePath(pathname)
  const hrefCtx = hrefCtxFromPath(path)
  let best: (ActiveNavMatch & { score: number }) | null = null
  for (const section of sections) {
    for (const item of section.items) {
      if (!includeHidden && item.state === "hidden") continue
      const own = ownScore(item, path, hrefCtx)
      const childHit = bestChild(item, path, hrefCtx, includeHidden)
      const score = Math.max(own, childHit?.score ?? -1)
      if (score < 0 || (best && score <= best.score)) continue
      // A child wins ties with its parent so the sub-tab lights up.
      const child = childHit && childHit.score >= own ? childHit.child : null
      best = {
        section,
        item,
        child,
        bleed: child ? child.item.bleed === true : item.item.bleed === true,
        score,
      }
    }
  }
  if (!best) return null
  return { section: best.section, item: best.item, child: best.child, bleed: best.bleed }
}

/** The active sub-tab of `item` for `pathname`, or `null`. */
export function activeChild(
  pathname: string,
  item: ResolvedNavItem,
  opts: { includeHidden?: boolean } = {},
): ResolvedNavItem | null {
  const path = normalizePath(pathname)
  return bestChild(item, path, hrefCtxFromPath(path), opts.includeHidden === true)?.child ?? null
}

// ── Task actions ──────────────────────────────────────────────────────────

export interface ResolvedTaskAction {
  id: string
  action: TaskAction
  href: string
}

/**
 * The palette verbs offered in `scope`. Kind, RBAC and role mismatches drop
 * the action; an add-on that is off drops it too (an action is a shortcut,
 * so the disabled-with-reason treatment belongs to the nav item instead).
 */
export function resolveTaskActions(
  scope: NavScope,
  ctx: NavResolveCtx,
): ResolvedTaskAction[] {
  if ((scope === "workspace" || scope === "project") && !ctx.ws) return []
  if (scope === "project" && !ctx.p) return []
  const hrefCtx = hrefCtxFor(ctx)
  return TASK_ACTIONS.filter(
    (a) =>
      a.scope === scope &&
      kindAllowed(a.allowedKinds, ctx.kind) &&
      actionAllowed(a.action, ctx.actions) &&
      meetsMinRole(ctx.role, a.minRole) &&
      addonEnabled(a.requiresAddon, ctx.effectiveAddons),
  ).map((a) => ({ id: a.id, action: a, href: a.href(hrefCtx) }))
}
