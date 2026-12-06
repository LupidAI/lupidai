/**
 * Crumb chain model (UX plan W2-T4, UX-33 / UX-12).
 *
 * The top-bar crumbs read `Tenant / Workspace ▾ / Project ▾ / Section /
 * Entity`. The scope segments (tenant, workspace, project) are rendered by
 * `components/workspace-switcher.tsx`; this module computes everything
 * AFTER the scope root:
 *
 *   - **Section** crumbs come from the nav config (`lib/nav`), so they carry
 *     the same labels as the sidebar and sub-tabs. A parent item and its
 *     active child both render (`Policies / Guided builder`). On `/tenant/*`
 *     the Settings item is followed by the active `SETTINGS_NAV` entry
 *     (`Settings / Governance`).
 *   - **Entity** crumbs are detail-page segments (`/devices/<id>`). The
 *     module never renders a raw id: it returns a generic fallback label
 *     ("Device") plus a `lookup` the renderer resolves against the TanStack
 *     cache (the detail page's own query key) to swap in the real name
 *     (hostname, fleet name, "Revision #n", …). The short id is exposed via
 *     `idHint` for a tooltip.
 *   - Remaining static tail segments (`/edit`, `/approve`) are sentence-cased.
 *
 * Pure functions, no React. `href` is set on every crumb; the renderer
 * drops the link on the final (current) crumb.
 */

import type { QueryKey } from "@tanstack/react-query"

import type { EntityKind } from "@/lib/entity-icons"
import { sentenceCase } from "@/lib/humanize"
import { activeItem, normalizePath, resolveNav } from "@/lib/nav/resolve"
import type { NavScope, ResolvedNavItem } from "@/lib/nav/types"
import type { DashboardRole } from "@/lib/types"

export interface Crumb {
  /** Sentence-case display text. Never a raw UUID. */
  label: string
  /** When omitted (or on the last crumb) the crumb renders as plain text. */
  href?: string
  /** Entity kind, for an optional glyph. */
  kind?: EntityKind
  /**
   * Set when `label` is a generic fallback for an entity whose name is not
   * cached yet: the short id to show in a tooltip.
   */
  idHint?: string
}

/** How the renderer resolves an entity crumb's name from the query cache. */
export interface EntityLookup {
  key: QueryKey
  /** Narrow the cached payload to a display name, or `null` when absent. */
  pick: (data: unknown) => string | null
}

export interface ParsedCrumbs {
  crumbs: Crumb[]
  /**
   * The entity crumb to resolve, if any: its index in `crumbs`, the raw id
   * and the cache lookup (`null` when no cached query carries the name).
   */
  entity: { index: number; id: string; lookup: EntityLookup | null } | null
}

export interface CrumbCtx {
  /** Raw `/workspaces/[ws]` segment (id or slug). */
  ws: string | null
  /** Raw `/projects/[p]` segment (id or slug). */
  p: string | null
  role: DashboardRole | null | undefined
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function isUuid(value: string): boolean {
  return UUID_RE.test(value)
}

/** `a1b2c3d4…` for a UUID, the value unchanged when already short. */
export function shortId(id: string): string {
  return id.length > 12 ? `${id.slice(0, 8)}…` : id
}

// ── Entity specs ──────────────────────────────────────────────────────────

interface EntityIds {
  scope: NavScope | "global"
  ws: string
  p: string
  id: string
}

interface EntitySpec {
  kind: EntityKind
  fallback: string
  /** The detail page's query key, when one exists for this scope. */
  key?: (ids: EntityIds) => QueryKey | null
  pick?: (data: unknown) => string | null
  /**
   * When set, a non-UUID segment is itself the display value (policy slugs,
   * operator-curated customer values) and is shown decoded.
   */
  literal?: boolean
  /**
   * Overrides the href of this entity's root crumb when the root path has no
   * page of its own (`agent/customers` is a tab of the Agent page, not a
   * route). Receives the parent crumb's href.
   */
  rootHref?: (parentHref: string) => string
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null
}

function strField(field: string): (data: unknown) => string | null {
  return (data) => {
    if (!isRecord(data)) return null
    const v = data[field]
    return typeof v === "string" && v.trim() ? v : null
  }
}

function pickRevision(data: unknown): string | null {
  if (!isRecord(data)) return null
  const title = data.title
  if (typeof title === "string" && title.trim()) return title
  const seq = data.seq
  return typeof seq === "number" ? `Revision #${seq}` : null
}

/**
 * Keyed by the last static segment of the matched nav path. The query keys
 * mirror the detail pages' own `useQuery` keys so the lookup is a cache hit
 * whenever the page has loaded.
 */
const ENTITY_SPECS: Record<string, EntitySpec> = {
  devices: {
    kind: "device",
    fallback: "Device",
    key: ({ ws, p, id }) => ["device", ws, p, id],
    pick: strField("machine_hostname"),
  },
  fleets: {
    kind: "fleet",
    fallback: "Fleet",
    key: ({ ws, p, id }) => ["fleet", ws, p, id],
    pick: strField("name"),
  },
  revisions: {
    kind: "revision",
    fallback: "Revision",
    key: ({ ws, p, id }) => ["revision", ws, p, id],
    pick: pickRevision,
  },
  "alert-rules": {
    kind: "alert_rule",
    fallback: "Alert rule",
    key: ({ p, id }) => ["project", p, "alert-rules", id],
    pick: strField("name"),
  },
  alerts: {
    kind: "alert",
    fallback: "Alert",
    key: ({ scope, p, id }) => (scope === "project" ? ["project", p, "alerts", id] : null),
    pick: strField("rule_name"),
  },
  users: { kind: "end_user", fallback: "User" },
  customers: {
    kind: "user",
    fallback: "Customer",
    literal: true,
    // `/agent/customers` has no page — the list lives in the Agent page's tab.
    rootHref: (parent) => `${parent}?tab=customers`,
  },
  policies: { kind: "policy", fallback: "Policy", literal: true },
  event: { kind: "event", fallback: "Event" },
  groups: {
    kind: "group",
    fallback: "Group",
    key: ({ id }) => ["groups", id],
    pick: strField("name"),
  },
  tenants: {
    kind: "tenant",
    fallback: "Tenant",
    key: ({ id }) => ["tenant", id],
    pick: strField("name"),
  },
  agents: {
    kind: "agent",
    fallback: "Agent",
    key: ({ id }) => ["agent", id],
    pick: strField("name"),
  },
}

/** Static segments that may follow an entity id (`/revisions/<id>/approve`). */
const TAIL_LABELS: Record<string, string> = {
  edit: "Edit",
  approve: "Approve",
  new: "New",
  diff: "Diff",
}

// ── Section crumbs (nav config) ───────────────────────────────────────────

function hrefPath(item: ResolvedNavItem): string {
  return normalizePath(item.href)
}

function interpolate(pattern: string, ctx: CrumbCtx): string {
  return pattern
    .replace(/:ws(?=\/|$)/g, ctx.ws ?? "")
    .replace(/:p(?=\/|$)/g, ctx.p ?? "")
}

/** Longest href / match pattern of `item` that `path` is at or under. */
function matchedPrefix(path: string, item: ResolvedNavItem, ctx: CrumbCtx): string | null {
  const candidates = [hrefPath(item), ...(item.item.match ?? []).map((m) => normalizePath(interpolate(m, ctx)))]
  let best: string | null = null
  for (const c of candidates) {
    if (c === "/" || !(path === c || path.startsWith(c + "/"))) continue
    if (!best || c.length > best.length) best = c
  }
  return best
}

interface SectionResult {
  crumbs: Crumb[]
  /** The matched nav path the entity tail follows. */
  base: string | null
}

function navScopeFor(pathname: string, ctx: CrumbCtx): NavScope | "global" {
  if (pathname.startsWith("/tenant")) return "tenant"
  // `/projects/new` is the workspace's "New project" nav item, not a project.
  if (ctx.ws && ctx.p && ctx.p !== "new") return "project"
  if (ctx.ws) return "workspace"
  return "global"
}

function sectionCrumbs(path: string, scope: NavScope | "global", ctx: CrumbCtx): SectionResult {
  if (scope === "global") return { crumbs: [], base: null }
  const resolveCtx = { ws: ctx.ws, p: ctx.p, actions: undefined, role: ctx.role }
  const sections = resolveNav(scope, resolveCtx)
  const match = activeItem(path, sections, { includeHidden: true })
  if (!match) return { crumbs: [], base: null }

  const crumbs: Crumb[] = []
  // Scope roots (project Overview, workspace Home, tenant Overview) are the
  // scope crumb itself — don't repeat them.
  if (match.item.item.exact && !match.child) return { crumbs, base: hrefPath(match.item) }

  crumbs.push({ label: match.item.item.label, href: match.item.href })
  let base = matchedPrefix(path, match.item, ctx) ?? hrefPath(match.item)
  if (match.child) {
    // A child whose href is the parent's (the "all" tab) adds no crumb.
    if (hrefPath(match.child) !== hrefPath(match.item)) {
      crumbs.push({ label: match.child.item.label, href: match.child.href })
    }
    const childBase = matchedPrefix(path, match.child, ctx)
    if (childBase && childBase.length >= base.length) base = childBase
  }

  // Tenant Settings: the settings layout's own sub-nav names the page
  // (`Settings / Governance`). `/tenant/settings` itself is just `Settings`.
  if (scope === "tenant" && match.item.id === "settings") {
    const settings = activeItem(path, resolveNav("settings", resolveCtx), { includeHidden: true })
    if (settings && hrefPath(settings.item) !== "/tenant/settings") {
      crumbs.push({ label: settings.item.item.label, href: settings.item.href })
      base = matchedPrefix(path, settings.item, ctx) ?? hrefPath(settings.item)
    }
  }
  return { crumbs, base }
}

// ── Entity + tail crumbs ──────────────────────────────────────────────────

function entityCrumbs(
  tail: string[],
  base: string,
  scope: NavScope | "global",
  ctx: CrumbCtx,
): { crumbs: Crumb[]; entity: ParsedCrumbs["entity"] } {
  const crumbs: Crumb[] = []
  let entity: ParsedCrumbs["entity"] = null
  let href = base
  // The entity root the next id belongs to (`devices` for `/devices/<id>`).
  let specKey = base.split("/").filter(Boolean).pop() ?? ""
  for (let i = 0; i < tail.length; i += 1) {
    const seg = tail[i]
    href = `${href}/${seg}`
    const spec = ENTITY_SPECS[specKey]
    const isStatic = seg in TAIL_LABELS || seg in ENTITY_SPECS
    if (spec && !isStatic) {
      // An entity id (or a literal value such as a policy slug).
      const decoded = safeDecode(seg)
      if (spec.literal && !isUuid(decoded)) {
        crumbs.push({ label: decoded, href, kind: spec.kind })
      } else {
        const key = spec.key?.({ scope, ws: ctx.ws ?? "", p: ctx.p ?? "", id: seg }) ?? null
        if (!entity) {
          entity = { index: crumbs.length, id: seg, lookup: key && spec.pick ? { key, pick: spec.pick } : null }
        }
        crumbs.push({ label: spec.fallback, href, kind: spec.kind, idHint: shortId(decoded) })
      }
      specKey = ""
      continue
    }
    if (seg in ENTITY_SPECS) {
      // A nested entity root (`agent/customers/<v>`, `audit/event/<id>`).
      // When the next segment is an id, the entity's own fallback label
      // already names the kind, so the root crumb is skipped.
      specKey = seg
      const next = tail[i + 1]
      const root = ENTITY_SPECS[seg]
      if (next !== undefined && !root.literal) continue
      // The running `href` stays the real path so the next entity crumb
      // keeps `<root>/<value>`; only this crumb's link is redirected.
      const parentHref = href.slice(0, href.length - seg.length - 1)
      crumbs.push({
        label: sentenceCase(seg.replace(/-/g, " ")),
        href: root.rootHref ? root.rootHref(parentHref) : href,
      })
      continue
    }
    specKey = ""
    if (isUuid(seg)) {
      crumbs.push({ label: "Detail", href, idHint: shortId(seg) })
      continue
    }
    crumbs.push({ label: TAIL_LABELS[seg] ?? sentenceCase(seg.replace(/-/g, " ")), href })
  }
  return { crumbs, entity }
}

function safeDecode(seg: string): string {
  try {
    return decodeURIComponent(seg)
  } catch {
    return seg
  }
}

// ── Public API ────────────────────────────────────────────────────────────

/**
 * Section + entity crumbs for `pathname`, to render after the scope
 * segments. Empty at a scope root (`/workspaces/W/projects/P`, `/tenant`).
 *
 * The caller is expected to resolve `entity.lookup` against the query cache
 * and, when it yields a name, replace `crumbs[entity.index].label` with it
 * (dropping `idHint`).
 */
export function parseCrumbs(pathname: string, ctx: CrumbCtx): ParsedCrumbs {
  const path = normalizePath(pathname)
  const scope = navScopeFor(path, ctx)
  if (scope === "global") return { crumbs: [], entity: null }
  // `/workspaces/new` is the create page, not a workspace.
  if (ctx.ws === "new") return { crumbs: [{ label: "New workspace", href: "/workspaces/new" }], entity: null }

  const section = sectionCrumbs(path, scope, ctx)
  if (!section.base) {
    // No nav match: fall back to sentence-cased segments past the scope root.
    const root = scope === "tenant" ? "/tenant" : scope === "project" ? `/workspaces/${ctx.ws}/projects/${ctx.p}` : `/workspaces/${ctx.ws}`
    const tail = path.startsWith(root + "/") ? path.slice(root.length + 1).split("/") : []
    const rest = entityCrumbs(tail, root, scope, ctx)
    return finish([], rest)
  }
  const tail = path.startsWith(section.base + "/") ? path.slice(section.base.length + 1).split("/") : []
  const rest = entityCrumbs(tail, section.base, scope, ctx)
  return finish(section.crumbs, rest)
}

function finish(
  head: Crumb[],
  rest: { crumbs: Crumb[]; entity: ParsedCrumbs["entity"] },
): ParsedCrumbs {
  const crumbs = [...head, ...rest.crumbs]
  const entity = rest.entity ? { ...rest.entity, index: rest.entity.index + head.length } : null
  return { crumbs, entity }
}

/**
 * Apply a resolved entity name to the parsed crumbs (pure, for the renderer
 * and tests). Returns the crumbs unchanged when `name` is empty.
 */
export function withEntityName(parsed: ParsedCrumbs, name: string | null | undefined): Crumb[] {
  if (!parsed.entity || !name) return parsed.crumbs
  return parsed.crumbs.map((c, i) =>
    i === parsed.entity?.index ? { label: name, href: c.href, kind: c.kind } : c,
  )
}
