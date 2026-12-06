/**
 * Navigation model types (UX plan §5 "Nav config", W2-T1).
 *
 * One declarative nav config (`lib/nav/config.ts`) drives the sidebar,
 * sub-tabs, command palette, G-chords, crumbs, the tenant settings index
 * and badges. These types are the contract between that config, the pure
 * resolver (`lib/nav/resolve.ts`) and every renderer.
 *
 * Nothing in here is React-specific: the config and resolver are plain data
 * + pure functions so they can be unit-tested and used from server code.
 */

import type { LucideIcon } from "lucide-react"

import type { Action } from "@/lib/actions"
import type { DashboardRole, ProjectKind } from "@/lib/types"

/** The scope a nav list belongs to. */
export type NavScope =
  /** `/workspaces/[ws]` (not inside a project). */
  | "workspace"
  /** `/workspaces/[ws]/projects/[p]`. */
  | "project"
  /** `/tenant/*` sidebar content. */
  | "tenant"
  /** The grouped sub-nav of the tenant Settings layout (`/tenant/settings/*`, `/tenant/platform/*`). */
  | "settings"
  /** The fixed bottom group of the sidebar (Workspaces picker, Tenant admin). */
  | "shell"

/** Values an item's `href` is built from. Unused ids are empty strings. */
export interface NavHrefCtx {
  ws: string
  p: string
}

/** Role floor for role-gated (tenant-plane) items. */
export type NavMinRole = "admin" | "superadmin"

/** Badge counters a renderer can attach to an item (filled by the badge hooks). */
export type NavBadgeKey =
  | "approvals"
  | "alerts"
  | "drift"
  | "silentDevices"
  | "revisionsPending"

export interface NavItem {
  /** Unique within its scope list (children included). */
  id: string
  /** Sentence-case label, glossary-compliant (§4). */
  label: string
  /** From `lib/entity-icons.ts` (one icon per concept, §3f). */
  icon: LucideIcon
  /** Destination. Query strings are allowed and ignored for matching. */
  href: (ctx: NavHrefCtx) => string
  /**
   * When true, `href` activates the item only on an exact path match (used
   * for scope roots such as project Overview, workspace Home and tenant
   * Overview, which would otherwise prefix-match every nested route).
   */
  exact?: boolean
  /**
   * Extra path prefixes that activate this item. Absolute paths with `:ws`
   * and `:p` placeholders, e.g. `"/workspaces/:ws/projects/:p/fleets"`.
   * Matching is segment-bounded (`/fleets` matches `/fleets/abc`, not `/fleetsx`).
   */
  match?: ReadonlyArray<string>
  /**
   * RBAC action required at the item's scope. Fails CLOSED: the item is
   * hidden when the action is not held, AND when the effective actions are
   * unknown (`NavResolveCtx.actions === undefined`: still loading or the
   * query errored). Omit it only for items every scope member may open.
   */
  action?: Action
  /** Role floor (tenant-plane items). Not met → item hidden. */
  minRole?: NavMinRole
  /** Add-on id. Off → item shown **disabled** with how to enable it (Principle 10). */
  requiresAddon?: string
  /** Project kinds that may see this item. Absent/empty = all kinds. Mismatch → hidden. */
  allowedKinds?: ReadonlyArray<ProjectKind>
  /** Sub-tabs. A parent with children is active when any child is. */
  children?: ReadonlyArray<NavItem>
  /** Which badge counter this item shows. */
  badgeKey?: NavBadgeKey
  /** Second key of a `G · <key>` chord (lower-case single letter). */
  chord?: string
  /** Extra search terms for the command palette. */
  keywords?: ReadonlyArray<string>
  /**
   * The test-id the pre-W2 tab strip used for this destination
   * (`project-tab-<id>`, `workspace-tab-<id>`, `tenant-tab-<id>`). Renderers
   * use it as `data-testid` so existing tests keep resolving.
   */
  legacyTestId?: string
  /** The page renders edge-to-edge (PageContainer `bleed`). */
  bleed?: boolean
}

export interface NavSection {
  id: string
  /** Sentence-case group header; absent = unlabelled group. */
  label?: string
  items: ReadonlyArray<NavItem>
  /**
   * Marks a section whose rows are data-driven. `"projects"`: the sidebar
   * renders the workspace's projects here (above the static items).
   */
  dynamic?: "projects"
}

// ── Resolver ──────────────────────────────────────────────────────────────

export type NavItemState = "visible" | "disabled" | "hidden"

/** Shape of the effective add-ons the resolver reads (`EffectiveAddonsResponse` compatible). */
export interface NavAddonState {
  addons: Readonly<Record<string, { enabled: boolean } | undefined>>
}

export interface NavResolveCtx {
  /** Workspace id. Required for `workspace` and `project` scope. */
  ws?: string | null
  /** Project id. Required for `project` scope. */
  p?: string | null
  /**
   * Project kind. `undefined` (project still loading) hides kind-gated
   * items rather than guessing; pass `project.kind ?? "agent"` to keep the
   * legacy default for kind-less fixtures.
   */
  kind?: ProjectKind | null
  /**
   * Effective add-ons. `undefined` (still loading) leaves add-on-gated items
   * visible rather than flashing them disabled.
   */
  effectiveAddons?: NavAddonState | null
  /**
   * Effective RBAC actions at the scope. `undefined` = unknown (still
   * loading, or the effective-actions query errored): fails CLOSED, so every
   * action-gated item (one that carries an `action`) resolves `hidden`
   * (FR-T1). It does NOT skip the RBAC check. This matches the
   * pre-overhaul strips' `<ActionGate fallback="hide">`, whose loading state
   * was never seen or focusable. Items gated only on `minRole` are unaffected.
   * Layout mode (`bleed`) must not depend on this: `useSectionNav` resolves
   * it separately with RBAC treated as permissive. The page itself still
   * enforces access.
   */
  actions: ReadonlySet<Action> | undefined
  /** Dashboard (session) role, for `minRole` items. */
  role: DashboardRole | null | undefined
}

export interface ResolvedNavItem {
  id: string
  item: NavItem
  /** Resolved destination (a parent points at its first non-hidden child). */
  href: string
  state: NavItemState
  /** Why the item is disabled (only when `state === "disabled"`). */
  disabledReason?: string
  /** Where to turn the missing add-on on (only when `state === "disabled"`). */
  enableHref?: string
  children: ResolvedNavItem[]
}

export interface ResolvedNavSection {
  id: string
  label?: string
  dynamic?: NavSection["dynamic"]
  items: ResolvedNavItem[]
}

export interface ActiveNavMatch {
  section: ResolvedNavSection
  /** The top-level item (what the sidebar highlights). */
  item: ResolvedNavItem
  /** The active sub-tab, when the item has children. */
  child: ResolvedNavItem | null
  /** Whether the active page renders edge-to-edge. */
  bleed: boolean
}

// ── Task actions and the account menu ─────────────────────────────────────

/** A verb ("New policy") for the command palette's Actions group. */
export interface TaskAction {
  id: string
  label: string
  icon: LucideIcon
  /** The scope the action is offered in. */
  scope: Extract<NavScope, "workspace" | "project">
  href: (ctx: NavHrefCtx) => string
  /**
   * RBAC action required to offer this verb. Fails CLOSED like
   * `NavItem.action`: dropped when not held or when the effective actions
   * are unknown (`undefined`).
   */
  action?: Action
  minRole?: NavMinRole
  requiresAddon?: string
  allowedKinds?: ReadonlyArray<ProjectKind>
  keywords?: ReadonlyArray<string>
}

/** Client-side commands the account menu runs instead of navigating. */
export type AccountCommand = "theme" | "comfortMode" | "shortcuts" | "signOut"

export interface AccountMenuEntry {
  id: string
  label: string
  icon: LucideIcon
  /** Navigation target. Exactly one of `href` / `command` is set. */
  href?: string
  command?: AccountCommand
  minRole?: NavMinRole
}
