"use client";

import { usePathname } from "next/navigation";

/**
 * Foundation A (Wave 0) — the single source of truth for deriving the active
 * governance scope from the URL. Before this hook, the tenant→workspace→project
 * scope regex was re-implemented in `workspace-switcher.tsx`, `lupi-shell.tsx`,
 * and `command-palette.tsx` (plus a dead `components/scope-picker.tsx`), which
 * risked divergence. Every consumer now imports from here.
 */
export type Scope = "tenant" | "workspace" | "project" | "global";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Which governance plane the pathname resolves to. */
export function deriveScope(pathname: string): Scope {
  if (pathname.startsWith("/tenant")) return "tenant";
  if (/^\/workspaces\/[^/]+\/projects\/[^/]+/.test(pathname)) return "project";
  if (/^\/workspaces\/[^/]+/.test(pathname)) return "workspace";
  return "global";
}

export interface ScopeIds {
  /** Raw first segment after `/workspaces/` — may be an id OR a slug OR the
   * literal `"new"` (the create page). Use for label/switcher matching. */
  workspaceSegment: string | null;
  /** Raw project segment (id or slug). */
  projectSegment: string | null;
  /** UUID-validated workspace id — `null` for non-UUID segments like
   * `/workspaces/new`, so it is safe to gate scoped API queries on (a raw
   * `"new"` would 403 and cascade into the access-denied boundary). */
  workspaceId: string | null;
  /** UUID-validated project id (same guard as `workspaceId`). */
  projectId: string | null;
}

export function scopeIdsFromPath(pathname: string): ScopeIds {
  const workspaceSegment =
    pathname.match(/^\/workspaces\/([^/]+)(?:\/|$)/)?.[1] ?? null;
  const projectSegment =
    pathname.match(/^\/workspaces\/[^/]+\/projects\/([^/]+)(?:\/|$)/)?.[1] ??
    null;
  return {
    workspaceSegment,
    projectSegment,
    workspaceId:
      workspaceSegment && UUID_RE.test(workspaceSegment)
        ? workspaceSegment
        : null,
    projectId:
      projectSegment && UUID_RE.test(projectSegment) ? projectSegment : null,
  };
}

export interface ActiveScope extends ScopeIds {
  scope: Scope;
  pathname: string;
}

/** Client hook: the active scope + resolved ids, derived from `usePathname()`. */
export function useActiveScope(): ActiveScope {
  const pathname = usePathname() ?? "";
  return { scope: deriveScope(pathname), pathname, ...scopeIdsFromPath(pathname) };
}
