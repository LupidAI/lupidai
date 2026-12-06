/**
 * Route coverage (UX-28, W2-T1).
 *
 * Every page under `app/(dashboard)/` must be reachable from the nav config
 * (an item's or a sub-tab's `href` / `match`, by the same longest-prefix
 * rule the sidebar uses), or be listed in ALLOWLIST with a reason. This is
 * what stops routes from going orphaned again (workspace Alerts, fleets,
 * push-principals and add-ons all were).
 *
 * The reverse is checked too: every nav destination must be a real page,
 * so the nav can never link to a 404.
 */

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

import { describe, expect, it } from "vitest"

import type { Action } from "@/lib/actions"
import type { ProjectKind } from "@/lib/types"

import { NAV_BY_SCOPE, TASK_ACTIONS } from "../config"
import { flattenNav, normalizePath, resolveNav, resolveTaskActions } from "../resolve"
import type { NavItem, NavResolveCtx, NavScope } from "../types"

const HERE = path.dirname(fileURLToPath(import.meta.url))
const DASHBOARD_DIR = path.resolve(HERE, "../../../app/(dashboard)")

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const P = "fe11fdc6-70db-4df6-8ce1-2ae2494569e4"

interface AllowEntry {
  reason: string
  /** The page may be absent (it is being added or deleted by another task). */
  transient?: boolean
}

/** Routes that intentionally have no nav entry. Keys are route patterns. */
const ALLOWLIST: Readonly<Record<string, AllowEntry>> = {
  "/": { reason: "Landing: redirects to the last-visited workspace, else /workspaces (W2-T7)" },
  "/onboarding": { reason: "First-run flow, entered by redirect and from the get-started checklist" },
  "/agents": { reason: "Redirect shim to /workspaces/{last}/agents (added in W2-T7)", transient: true },
  "/agents/[id]": { reason: "Agent deep-link resolver: forwards to the agent's workspace/project" },
  "/workspaces/[ws]/firings": { reason: "Redirect shim: permanent redirect to workspace Alerts" },
  "/workspaces/[ws]/projects/[p]/activity": { reason: "Redirect shim: forwards to project Overview" },
  "/workspaces/[ws]/projects/[p]/addons": { reason: "Redirect shim: forwards to project Add-ons (/integrations)" },
  "/workspaces/[ws]/projects/[p]/endpoints": { reason: "Device health page; redirect to Devices lands in W3-T7" },
  "/tenant/settings/webhooks": { reason: "Stub page; deleted in W2-T7 (redirects to /tenant/settings)", transient: true },
}

/** Nav destinations whose page another wave-2 task is adding. */
const PENDING_PAGES: Readonly<Record<string, string>> = {
  "/workspaces/[ws]/agents": "Interim workspace Agents page (added in W2-T7, replaced in W3-T2)",
}

// ── Route discovery ───────────────────────────────────────────────────────

function findPages(dir: string): string[] {
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === "__tests__" || entry.name === "node_modules") continue
      out.push(...findPages(full))
    } else if (entry.name === "page.tsx" || entry.name === "page.ts") {
      out.push(full)
    }
  }
  return out
}

/** `app/(dashboard)/workspaces/[ws]/page.tsx` → `/workspaces/[ws]`. */
function toRoutePattern(file: string): string {
  const rel = path.relative(DASHBOARD_DIR, path.dirname(file))
  const segments = rel
    .split(path.sep)
    .filter((s) => s !== "" && s !== ".")
    // Route groups `(name)` and parallel slots `@name` don't appear in the URL.
    .filter((s) => !/^\(.*\)$/.test(s) && !s.startsWith("@"))
  return "/" + segments.join("/")
}

/** A concrete sample URL for a pattern (`[ws]`/`[p]` → real-looking ids). */
function toSamplePath(pattern: string): string {
  return pattern
    .split("/")
    .map((seg) => {
      if (seg === "[ws]") return WS
      if (seg === "[p]") return P
      if (/^\[.*\]$/.test(seg)) return "sample-id"
      return seg
    })
    .join("/")
}

function patternRegex(pattern: string): RegExp {
  const body = pattern
    .split("/")
    .map((seg) => (/^\[.*\]$/.test(seg) ? "[^/]+" : seg.replace(/[.*+?^${}()|\\]/g, "\\$&")))
    .join("/")
  return new RegExp(`^${body === "" ? "/" : body}$`)
}

const PAGE_PATTERNS = findPages(DASHBOARD_DIR).map(toRoutePattern).sort()

// ── Nav, resolved as permissively as possible ─────────────────────────────

function everyAction(): Set<Action> {
  const set = new Set<Action>()
  const walk = (items: ReadonlyArray<NavItem>) => {
    for (const i of items) {
      if (i.action) set.add(i.action)
      walk(i.children ?? [])
    }
  }
  for (const sections of Object.values(NAV_BY_SCOPE)) for (const s of sections) walk(s.items)
  for (const a of TASK_ACTIONS) if (a.action) set.add(a.action)
  return set
}

const KINDS: ProjectKind[] = ["agent", "endpoint", "infra"]

function permissiveCtx(kind: ProjectKind): NavResolveCtx {
  return {
    ws: WS,
    p: P,
    kind,
    effectiveAddons: undefined,
    actions: everyAction(),
    role: "superadmin",
  }
}

const SCOPES = Object.keys(NAV_BY_SCOPE) as NavScope[]

/**
 * One path a nav item answers to: its `href` (honouring `exact`) or one of
 * its `match` prefixes. `owner` is the top-level item it belongs to, so a
 * parent and its own sub-tabs count as one destination.
 */
interface NavTarget {
  owner: string
  scope: NavScope
  path: string
  exact: boolean
}

function interpolate(pattern: string): string {
  return pattern.replace(/:ws\b/g, WS).replace(/:p\b/g, P)
}

function collectTargets(): NavTarget[] {
  const out: NavTarget[] = []
  for (const kind of KINDS) {
    for (const scope of SCOPES) {
      for (const section of resolveNav(scope, permissiveCtx(kind))) {
        for (const top of section.items) {
          const owner = `${scope}/${top.id}`
          for (const item of flattenNav([{ id: section.id, items: [top] }], { includeHidden: true })) {
            out.push({
              owner,
              scope,
              path: normalizePath(item.item.href({ ws: WS, p: P })),
              exact: item.item.exact === true,
            })
            for (const m of item.item.match ?? []) {
              out.push({ owner, scope, path: normalizePath(interpolate(m)), exact: false })
            }
          }
        }
      }
    }
  }
  return out
}

const TARGETS = collectTargets()

/**
 * A prefix is a catch-all when another destination's page lives under it:
 * shell "Tenant admin" (`/tenant`) contains every tenant item, TENANT_NAV
 * Settings (`/tenant/settings`, `/tenant/platform`) contains SETTINGS_NAV.
 * Letting those prefix-match would make any new `/tenant/foo` page, or a
 * deleted Groups/Billing/Governance item, look covered — so a catch-all
 * counts only for its own exact path.
 */
function isCatchAll(t: NavTarget, all: ReadonlyArray<NavTarget>): boolean {
  return all.some((u) => u.owner !== t.owner && u.path.startsWith(t.path + "/"))
}

/** Pages under these trees belong to the settings sub-nav (SETTINGS_NAV) only. */
const SETTINGS_TREES = ["/tenant/settings", "/tenant/platform"]

/**
 * Whether some target in `targets` covers `samplePath`. Catch-all status is
 * judged against the whole config, so removing an item in `coveredWithout`
 * cannot turn its catch-all parent back into a prefix match.
 */
function coveredBy(samplePath: string, targets: ReadonlyArray<NavTarget>): boolean {
  const path = normalizePath(samplePath)
  const inSettingsTree = SETTINGS_TREES.some((root) => path.startsWith(root + "/"))
  return targets.some((t) => {
    if (inSettingsTree && t.scope !== "settings") return false
    if (path === t.path) return true
    if (t.exact || t.path === "/") return false
    return path.startsWith(t.path + "/") && !isCatchAll(t, TARGETS)
  })
}

function coveredByNav(samplePath: string): boolean {
  return coveredBy(samplePath, TARGETS)
}

/** The same check with some top-level items (`scope/id`) removed from the nav. */
function coveredWithout(samplePath: string, owners: ReadonlyArray<string>): boolean {
  return coveredBy(samplePath, TARGETS.filter((t) => !owners.includes(t.owner)))
}

function navHrefs(): string[] {
  const hrefs = new Set<string>()
  for (const kind of KINDS) {
    for (const scope of SCOPES) {
      for (const item of flattenNav(resolveNav(scope, permissiveCtx(kind)), { includeHidden: true })) {
        hrefs.add(normalizePath(item.item.href({ ws: WS, p: P })))
      }
      for (const a of resolveTaskActions(scope, permissiveCtx(kind))) hrefs.add(normalizePath(a.href))
    }
  }
  return [...hrefs].sort()
}

// ── Tests ─────────────────────────────────────────────────────────────────

describe("route coverage", () => {
  it("finds the dashboard pages", () => {
    expect(PAGE_PATTERNS.length).toBeGreaterThan(50)
    expect(PAGE_PATTERNS).toContain("/workspaces/[ws]/projects/[p]/policies/builder")
  })

  it("every dashboard route is reachable from the nav config or allowlisted with a reason", () => {
    const orphans = PAGE_PATTERNS.filter(
      (pattern) => !(pattern in ALLOWLIST) && !coveredByNav(toSamplePath(pattern)),
    )
    expect(orphans, `Routes with no nav entry — add them to lib/nav/config.ts or ALLOWLIST:\n${orphans.join("\n")}`).toEqual([])
  })

  it("allowlist entries carry a reason and still exist (unless transient)", () => {
    for (const [pattern, entry] of Object.entries(ALLOWLIST)) {
      expect(entry.reason.trim().length, pattern).toBeGreaterThan(10)
      if (!entry.transient) expect(PAGE_PATTERNS, `stale allowlist entry ${pattern}`).toContain(pattern)
    }
  })

  it("every nav destination is a real page (no nav link to a 404)", () => {
    const routes = [...PAGE_PATTERNS, ...Object.keys(PENDING_PAGES)].map(patternRegex)
    const dead = navHrefs().filter((href) => !routes.some((re) => re.test(href)))
    expect(dead, `Nav hrefs with no page:\n${dead.join("\n")}`).toEqual([])
  })

  it("previously orphaned routes now have nav homes (UX-28)", () => {
    for (const pattern of [
      "/workspaces/[ws]/alerts",
      "/workspaces/[ws]/addons",
      "/workspaces/[ws]/projects/[p]/fleets/[fleet_id]",
      "/workspaces/[ws]/projects/[p]/capabilities",
      "/workspaces/[ws]/projects/[p]/settings/push-principals",
      "/tenant/workspaces",
      "/tenant/settings",
    ]) {
      expect(coveredByNav(toSamplePath(pattern)), pattern).toBe(true)
    }
  })

  it("catch-all prefixes do not cover pages they don't list (shell Tenant admin, tenant Settings)", () => {
    for (const orphan of [
      "/tenant/foo",
      "/tenant/foo/bar",
      "/tenant/settings/webhooks",
      "/tenant/settings/foo",
      "/tenant/platform/foo",
      "/workspaces/foo",
    ]) {
      expect(coveredByNav(orphan), orphan).toBe(false)
    }
    // Detail pages under a non-catch-all item stay covered.
    expect(coveredByNav("/tenant/groups/g1")).toBe(true)
    expect(coveredByNav("/tenant/platform/tenants/t1")).toBe(true)
  })

  it("settings and platform pages are checked against SETTINGS_NAV only", () => {
    expect(coveredWithout("/tenant/settings/governance", ["settings/governance"])).toBe(false)
    expect(coveredWithout("/tenant/platform/siem", ["settings/siem"])).toBe(false)
    // The settings index and platform root are still the tenant Settings item's.
    expect(coveredByNav("/tenant/settings")).toBe(true)
    expect(coveredByNav("/tenant/platform")).toBe(true)
  })

  it("removing any tenant or settings nav item orphans its page", () => {
    const owners = [...new Set(TARGETS.filter((t) => t.scope === "tenant" || t.scope === "settings").map((t) => t.owner))]
    expect(owners.length).toBeGreaterThan(15)
    for (const owner of owners) {
      const own = TARGETS.filter((t) => t.owner === owner)
      for (const t of own) {
        // Skip paths another destination links to directly (e.g. `/tenant` is
        // also the shell's Tenant admin link).
        if (TARGETS.some((u) => u.owner !== owner && u.path === t.path)) continue
        // Only real pages: `match`-only aliases may have no page of their own.
        if (!PAGE_PATTERNS.map(patternRegex).some((re) => re.test(t.path))) continue
        expect(coveredWithout(t.path, [owner]), `${owner} → ${t.path}`).toBe(false)
      }
    }
  })
})
