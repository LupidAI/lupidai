"use client";

import { useEffect, useMemo, useRef } from "react";
import { useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";

import { useActiveScope } from "@/hooks/use-active-scope";
import { useAuth } from "@/hooks/use-auth";
import { useScopeActions } from "@/hooks/use-workspace-badges-query";
import { api } from "@/lib/api";
import {
  chordTarget,
  meetsMinRole,
  resolveNav,
  resolveTaskActions,
  type ResolvedTaskAction,
} from "@/lib/nav/resolve";
import type {
  NavResolveCtx,
  NavScope,
  ResolvedNavItem,
  ResolvedNavSection,
} from "@/lib/nav/types";
import type { DashboardRole, ProjectKind } from "@/lib/types";

// ── Scope-aware nav context (shared by G-chords, the palette and the legend) ─
//
// One place that turns the URL + cached project/add-on/RBAC state into the
// resolved nav (`lib/nav/resolve.ts`). The queries reuse the project layout's
// and `useEffectiveActions`' keys, so inside a scope they are cache hits.

/** The nav scope of the current page; `null` on scope-less pages (`/workspaces`, `/onboarding`). */
export type CurrentNavScope = Extract<NavScope, "workspace" | "project" | "tenant"> | null;

export interface ScopeNav {
  scope: CurrentNavScope;
  workspaceId: string | null;
  projectId: string | null;
  /** Project kind (`null` outside a project or while it loads). */
  kind: ProjectKind | null;
  role: DashboardRole | null;
  /** Resolver context of the current scope. */
  ctx: NavResolveCtx;
  /** Resolved nav of the current scope (empty when scope is `null`). */
  sections: ResolvedNavSection[];
  /** Resolved workspace nav (also inside a project; empty without a workspace). */
  workspaceSections: ResolvedNavSection[];
  /** Resolved tenant nav (every role; items are gated by their own `minRole`). */
  tenantSections: ResolvedNavSection[];
  /** Resolved tenant settings sub-nav (empty unless in tenant scope or the role is admin+). */
  settingsSections: ResolvedNavSection[];
  /**
   * Where a `G · <key>` chord looks, in order: the current scope, then (in a
   * project) the workspace, then the tenant. The first visible match wins.
   */
  chain: ResolvedNavSection[][];
  /** Palette verbs offered in the current scope. */
  taskActions: ResolvedTaskAction[];
}

function roleFromAuth(auth: {
  role?: DashboardRole | null;
  isSuperAdmin?: boolean;
  isAdmin?: boolean;
}): DashboardRole | null {
  if (auth.role) return auth.role;
  if (auth.isSuperAdmin) return "superadmin";
  if (auth.isAdmin) return "admin";
  return null;
}

export function useScopeNav(): ScopeNav {
  const active = useActiveScope();
  const auth = useAuth();
  const role = roleFromAuth(auth);

  const workspaceId = active.workspaceId ?? null;
  const projectId = workspaceId ? (active.projectId ?? null) : null;
  const scope: CurrentNavScope =
    active.scope === "tenant"
      ? "tenant"
      : projectId
        ? "project"
        : workspaceId
          ? "workspace"
          : null;

  // Same keys + fetches as the project layout.
  const projectQ = useQuery({
    queryKey: ["projects", workspaceId ?? "", projectId ?? ""],
    queryFn: () => api.projects.get(workspaceId as string, projectId as string),
    enabled: scope === "project",
    retry: false,
    staleTime: 30_000,
  });
  const addonsQ = useQuery({
    queryKey: ["project", projectId ?? "", "addons", "effective"],
    queryFn: () => api.addons.getEffective(projectId as string),
    enabled: scope === "project",
    retry: false,
    staleTime: 30_000,
  });
  const wsActions = useScopeActions("workspace", workspaceId);
  const projectActions = useScopeActions("project", scope === "project" ? projectId : null);

  // Legacy kind-less projects are agent projects; unknown while loading.
  const kind: ProjectKind | null =
    scope === "project" && projectQ.data ? (projectQ.data.kind ?? "agent") : null;
  const effectiveAddons = scope === "project" ? (addonsQ.data ?? undefined) : undefined;

  return useMemo<ScopeNav>(() => {
    const wsCtx: NavResolveCtx = { ws: workspaceId, actions: wsActions, role };
    const projectCtx: NavResolveCtx = {
      ws: workspaceId,
      p: projectId,
      kind,
      effectiveAddons,
      actions: projectActions,
      role,
    };
    const tenantCtx: NavResolveCtx = { actions: undefined, role };

    const workspaceSections = workspaceId ? resolveNav("workspace", wsCtx) : [];
    const projectSections = scope === "project" ? resolveNav("project", projectCtx) : [];
    // The tenant nav is resolved for every role: its per-item `minRole` gates
    // decide what an operator sees (Compliance, and so G·C, is open to every
    // role; Team / Groups / Billing are admin-only). The settings sub-nav is
    // the Tenant admin area, so outside tenant scope only admins get it.
    const tenantSections = resolveNav("tenant", tenantCtx);
    const settingsReachable = scope === "tenant" || meetsMinRole(role, "admin");
    const settingsSections = settingsReachable ? resolveNav("settings", tenantCtx) : [];

    const sections =
      scope === "project"
        ? projectSections
        : scope === "workspace"
          ? workspaceSections
          : scope === "tenant"
            ? tenantSections
            : [];
    const ctx = scope === "project" ? projectCtx : scope === "tenant" ? tenantCtx : wsCtx;

    const chain: ResolvedNavSection[][] = [];
    if (scope === "project") chain.push(projectSections, workspaceSections);
    else if (scope === "workspace") chain.push(workspaceSections);
    chain.push(tenantSections);

    const taskActions =
      scope === "project" || scope === "workspace" ? resolveTaskActions(scope, ctx) : [];

    return {
      scope,
      workspaceId,
      projectId,
      kind,
      role,
      ctx,
      sections,
      workspaceSections,
      tenantSections,
      settingsSections,
      chain: chain.filter((s) => s.length > 0),
      taskActions,
    };
  }, [scope, workspaceId, projectId, kind, effectiveAddons, wsActions, projectActions, role]);
}

// ── G+key chord navigation (Linear-style) ────────────────────────────────────
// Press G, then a second key within 800ms to jump to a page. Ignored when
// focus is inside <input>, <textarea>, <select> or contenteditable.
//
// Chords are declared on the nav items themselves (`chord` in
// lib/nav/config.ts) and resolve against the VISIBLE items of the current
// scope's resolved nav, falling back to the workspace (inside a project) and
// then the tenant nav:
//   G·A → the project's Agent or Devices (whichever the kind shows), else the
//         workspace's Agents.
//   G·P → the project's Approvals when visible, else the workspace's.
// A chord with no visible target (e.g. G·V on an endpoint project, which has
// no Credentials) does nothing.

/** Legend order of the chord keys (matches the config's chord assignments). */
const CHORD_ORDER = ["h", "a", "s", "p", "l", "n", "v", "m", "y", "c", "u"] as const;

export interface ChordLegendEntry {
  /** Display form, e.g. `"G · A"`. */
  key: string;
  /** The second key, lower-case. */
  letter: string;
  /** Label of the destination it opens here ("Devices", "Agents", …). */
  label: string;
  href: string;
  /** The resolved item it opens. */
  target: ResolvedNavItem;
}

/** The visible destination for `G · <key>` in a chord chain, or `null`. */
export function chordDestination(
  resolved: ReadonlyArray<ReadonlyArray<ResolvedNavSection>>,
  key: string,
): ResolvedNavItem | null {
  for (const sections of resolved) {
    const hit = chordTarget(sections, key);
    if (hit) return hit;
  }
  return null;
}

/**
 * The chords available in `resolved` (a chord chain from `useScopeNav`, or a
 * single scope's sections), in legend order. Chords with no visible target
 * are left out, so the legend never lists a shortcut that does nothing.
 */
export function chordLegend(
  resolved: ReadonlyArray<ReadonlyArray<ResolvedNavSection>> | ReadonlyArray<ResolvedNavSection>,
): ChordLegendEntry[] {
  const chain = isChain(resolved) ? resolved : [resolved as ReadonlyArray<ResolvedNavSection>];
  const out: ChordLegendEntry[] = [];
  for (const letter of CHORD_ORDER) {
    const target = chordDestination(chain, letter);
    if (!target) continue;
    out.push({
      key: `G · ${letter.toUpperCase()}`,
      letter,
      label: target.item.label,
      href: target.href,
      target,
    });
  }
  return out;
}

function isChain(
  v: ReadonlyArray<ReadonlyArray<ResolvedNavSection>> | ReadonlyArray<ResolvedNavSection>,
): v is ReadonlyArray<ReadonlyArray<ResolvedNavSection>> {
  return v.length > 0 && Array.isArray(v[0]);
}

function isTypingTarget(el: Element | null): boolean {
  if (!el) return false;
  const tag = (el as HTMLElement).tagName?.toLowerCase();
  return (
    tag === "input" ||
    tag === "textarea" ||
    tag === "select" ||
    (el as HTMLElement).isContentEditable
  );
}

export function useNavShortcuts() {
  const router = useRouter();
  const { chain } = useScopeNav();
  // Keep the latest chain in a ref so the keydown listener binds ONCE
  // (avoids re-registering on every navigation) while still resolving chords
  // against the current scope. Updated in an effect — never during render.
  const chainRef = useRef(chain);
  const chordRef = useRef(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    chainRef.current = chain;
  }, [chain]);

  useEffect(() => {
    const clear = () => {
      chordRef.current = false;
      if (timerRef.current) clearTimeout(timerRef.current);
    };

    const onKeyDown = (e: KeyboardEvent) => {
      // Ignore when modifier keys are held (⌘K, Ctrl+K, etc.)
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      // Ignore when typing in a form element
      if (isTypingTarget(document.activeElement)) return;

      if (e.key === "g" || e.key === "G") {
        if (timerRef.current) clearTimeout(timerRef.current);
        chordRef.current = true;
        timerRef.current = setTimeout(clear, 800);
        return;
      }

      // ? key — toggle the keyboard shortcut legend (opens it, or closes it
      // when it is already open). The palette and account menu send
      // `open-shortcut-legend`, which only ever opens it.
      if (e.key === "?") {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("toggle-shortcut-legend"));
        return;
      }

      if (chordRef.current) {
        const target = chordDestination(chainRef.current, e.key);
        if (target) {
          e.preventDefault();
          router.push(target.href);
        }
        clear();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      clear();
    };
  }, [router]);
}
