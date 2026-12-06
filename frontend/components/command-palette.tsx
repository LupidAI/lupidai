"use client";

import { useState, useEffect, useRef, useCallback, useDeferredValue, useMemo } from "react";
import { useRouter } from "next/navigation";
import { signOut } from "next-auth/react";
import { useTheme } from "next-themes";
import {
  Bot, Building2, Search, ArrowRight, CornerDownLeft, User, Activity,
  Server, BellRing, Zap, Copy, RefreshCw, Snowflake, KeyRound, Lock,
  FolderKanban,
} from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { useFocusTrap } from "@/hooks/use-focus-trap";
import { chordLegend, useScopeNav } from "@/hooks/use-nav-shortcuts";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { iconFor } from "@/lib/entity-icons";
import { humanizeIdentifier, humanizeRole } from "@/lib/humanize";
import { ACCOUNT_NAV, SHELL_NAV } from "@/lib/nav/config";
import type { ResolvedNavItem, ResolvedNavSection } from "@/lib/nav/types";
import { formatWithTz } from "@/lib/time";
import { cn } from "@/lib/utils";
import type { SearchResponse } from "@/lib/types";

// ── Palette model ─────────────────────────────────────────────────────────────
// The palette is scope-aware (UX plan W2-T6): its "Go to" group is the current
// scope's resolved nav from `lib/nav/config.ts` (the same list the sidebar and
// sub-tabs render), so a project only offers what its kind, add-ons and the
// operator's RBAC allow. Groups, in order:
//
//   Go to         — the current scope's visible nav items + sub-tabs. Items
//                   whose add-on is off are listed with the reason and open
//                   the add-on page instead (Principle 10).
//   Actions       — TASK_ACTIONS for the scope (kind/RBAC filtered), plus the
//                   in-place conveniences (copy tenant ID, refresh data).
//   Switch        — the operator's workspaces and the current workspace's projects.
//   Tenant admin  — TENANT_NAV (admins; in tenant scope it is "Go to"), and the
//                   tenant settings pages once the operator starts typing.
//   Preferences   — theme, keyboard shortcuts, security keys, sign out.
//   Danger zone   — navigate-only shortcuts to guarded destructive controls.
//
// NAV-7 — a row either NAVIGATES (`href`) or runs an in-place ACTION (`run`).
// Destructive operations (freeze / rotate) stay navigation rows that route to
// the guarded control whose typed-confirm dialog fires the mutation — the
// palette never fires a destructive mutation inline (focus-trap + safety).

type GroupId = "goto" | "actions" | "switch" | "tenant" | "preferences" | "danger";

interface PaletteItem {
  key: string;
  group: GroupId;
  label: string;
  /** Secondary text: the parent of a sub-tab, "Current", a disabled reason… */
  context?: string;
  icon: React.ElementType;
  /** Navigation target (nav rows). */
  href?: string;
  /** In-place action (action rows). Awaited if it returns a promise. */
  run?: () => void | Promise<void>;
  testId: string;
  /** `G · X` hint when a chord opens this row's destination here. */
  shortcut?: string;
  /** Set when the destination's add-on is off; the row opens `href` (the add-on page). */
  disabledReason?: string;
  /** A sub-tab, rendered indented under its parent. */
  indent?: boolean;
  /** Only listed once the operator types a query. */
  searchOnly?: boolean;
  /** Lower-cased search text. */
  haystack: string;
}

/** True when the row runs an in-place action rather than navigating. */
function isActionItem(i: PaletteItem): boolean {
  return typeof i.run === "function";
}

function slug(label: string): string {
  return label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function haystackOf(...parts: ReadonlyArray<string | ReadonlyArray<string> | undefined>): string {
  return parts
    .flatMap((p) => (p === undefined ? [] : typeof p === "string" ? [p] : [...p]))
    .join(" ")
    .toLowerCase();
}

/** Every whitespace-separated term of `query` appears in the row's search text. */
function matches(item: PaletteItem, query: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return terms.every((t) => item.haystack.includes(t));
}

/**
 * Rows for one resolved nav list: each non-hidden item, then its non-hidden
 * sub-tabs (skipping the sub-tab that is the parent's own landing page, and
 * the sub-tabs of a disabled parent).
 */
function navRows(
  sections: ReadonlyArray<ResolvedNavSection>,
  opts: {
    group: GroupId;
    testIdPrefix: string;
    groupLabel: string;
    shortcuts: Map<ResolvedNavItem, string>;
    searchOnly?: boolean;
  },
): PaletteItem[] {
  const rows: PaletteItem[] = [];
  const push = (r: ResolvedNavItem, parent: ResolvedNavItem | null, sectionLabel?: string) => {
    const disabled = r.state === "disabled";
    rows.push({
      key: `${opts.testIdPrefix}:${r.id}`,
      group: opts.group,
      label: r.item.label,
      context: disabled ? r.disabledReason : parent?.item.label,
      icon: disabled ? Lock : r.item.icon,
      href: disabled ? (r.enableHref ?? r.href) : r.href,
      testId: `${opts.testIdPrefix}-${r.id}`,
      shortcut: opts.shortcuts.get(r),
      disabledReason: disabled ? r.disabledReason : undefined,
      indent: parent !== null,
      searchOnly: opts.searchOnly,
      haystack: haystackOf(
        r.item.label,
        parent?.item.label,
        sectionLabel,
        opts.groupLabel,
        r.item.keywords ?? [],
      ),
    });
  };
  for (const section of sections) {
    for (const item of section.items) {
      if (item.state === "hidden") continue;
      push(item, null, section.label);
      // A disabled parent's sub-tabs share its reason; one row says it.
      if (item.state === "disabled") continue;
      for (const child of item.children) {
        if (child.state === "hidden") continue;
        if (child.href === item.href) continue;
        push(child, item, section.label);
      }
    }
  }
  return rows;
}

const GROUP_ORDER: GroupId[] = ["goto", "actions", "switch", "tenant", "preferences", "danger"];
/** Page-listing groups whose rows are de-duplicated by destination. */
const DEDUPED_GROUPS: ReadonlySet<GroupId> = new Set<GroupId>(["goto", "tenant", "preferences"]);

// ── Visual rhythm shared by every row (theme tokens; Principle 2/3) ────────────
const sectionHeaderCls = "px-4 pt-3 pb-1 text-meta font-medium text-fg-tertiary";
const itemBtnCls       = "w-full flex items-center gap-3 px-4 py-2 text-left text-body transition-colors duration-75 text-fg-secondary hover:bg-accent disabled:opacity-50 disabled:cursor-not-allowed";
const activeRowCls     = "bg-accent text-foreground";
const itemIconCls      = "size-[15px] shrink-0 text-fg-tertiary";
const itemTrailingCls  = "ml-auto shrink-0 text-meta text-fg-tertiary";

// ── Component ─────────────────────────────────────────────────────────────────
export function CommandPalette() {
  const [open, setOpen]       = useState(false);
  const [query, setQuery]     = useState("");
  const [activeIdx, setIdx]   = useState(0);
  const [mounted, setMounted] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef  = useRef<HTMLDivElement>(null);
  // ENT-9 — trap Tab within the palette + restore focus to the trigger on
  // close. The palette focuses its search input itself (below), so no
  // focusFirstOnOpen here.
  const panelRef = useFocusTrap<HTMLDivElement>(open);
  const router   = useRouter();
  const { isAdmin, isSuperAdmin, user } = useAuth();
  const nav = useScopeNav();
  const { resolvedTheme, setTheme } = useTheme();
  const queryClient = useQueryClient();
  const tenantId = user?.tenant_id ?? null;
  const workspaceId = nav.workspaceId;

  // ── Switch group data (same keys as the workspace switcher) ─────────────────
  const { data: workspacesData } = useQuery({
    queryKey: ["workspaces", "list", "switcher"],
    queryFn: () => api.workspaces.list({ include: "member" }),
    enabled: open,
    staleTime: 60_000,
  });
  const { data: projectsData } = useQuery({
    queryKey: ["workspaces", workspaceId, "projects"],
    queryFn: () => api.projects.list(workspaceId as string),
    enabled: open && !!workspaceId,
    staleTime: 60_000,
  });

  // ── Static rows (everything except the entity search) ───────────────────────
  const items = useMemo<PaletteItem[]>(() => {
    const list: PaletteItem[] = [];
    const shortcuts = new Map<ResolvedNavItem, string>();
    for (const c of chordLegend(nav.chain)) shortcuts.set(c.target, c.key.replace(/\s/g, ""));

    // Go to — the current scope's nav. Scope-less pages (`/workspaces`) get
    // the shell's Workspaces picker.
    if (nav.scope) {
      list.push(
        ...navRows(nav.sections, {
          group: "goto",
          groupLabel: "Go to",
          testIdPrefix: nav.scope === "tenant" ? "palette-tenant" : "palette-nav",
          shortcuts,
        }),
      );
    } else {
      const workspacesItem = SHELL_NAV[0]?.items.find((i) => i.id === "workspaces");
      if (workspacesItem) {
        list.push({
          key: "shell:workspaces",
          group: "goto",
          label: workspacesItem.label,
          icon: workspacesItem.icon,
          href: workspacesItem.href({ ws: "", p: "" }),
          testId: "palette-nav-workspaces",
          haystack: haystackOf(workspacesItem.label, workspacesItem.keywords ?? [], "go to"),
        });
      }
    }

    // Actions — scope verbs, then in-place conveniences.
    for (const t of nav.taskActions) {
      list.push({
        key: `task:${t.id}`,
        group: "actions",
        label: t.action.label,
        icon: t.action.icon,
        href: t.href,
        testId: `palette-task-${t.id}`,
        haystack: haystackOf(t.action.label, t.action.keywords ?? [], "actions"),
      });
    }
    list.push(
      {
        key: "action:copy-tenant-id",
        group: "actions",
        label: "Copy current tenant ID",
        icon: Copy,
        run: async () => {
          if (!tenantId) throw new Error("No tenant in session");
          await navigator.clipboard.writeText(tenantId);
          toast.success("Tenant ID copied to clipboard");
        },
        testId: "palette-action-copy-current-tenant-id",
        haystack: haystackOf("Copy current tenant ID", "actions clipboard"),
      },
      {
        key: "action:refresh",
        group: "actions",
        label: "Refresh data",
        icon: RefreshCw,
        run: async () => {
          await queryClient.invalidateQueries();
          toast.success("Refreshed all views");
        },
        testId: "palette-action-refresh-data",
        haystack: haystackOf("Refresh data", "actions reload"),
      },
    );

    // Switch — workspaces, then the current workspace's projects.
    for (const w of workspacesData?.workspaces ?? []) {
      const current = w.workspace_id === workspaceId;
      list.push({
        key: `switch-ws:${w.workspace_id}`,
        group: "switch",
        label: w.name,
        context: current ? "Current workspace" : "Workspace",
        icon: Building2,
        href: `/workspaces/${w.workspace_id}`,
        testId: `palette-switch-workspace-${w.workspace_id}`,
        haystack: haystackOf(w.name, w.slug ?? "", "switch workspace"),
      });
    }
    if (workspaceId) {
      for (const p of projectsData?.projects ?? []) {
        const current = p.project_id === nav.projectId;
        list.push({
          key: `switch-p:${p.project_id}`,
          group: "switch",
          label: p.name,
          context: current ? "Current project" : "Project",
          icon: p.kind ? iconFor(p.kind) : FolderKanban,
          href: `/workspaces/${workspaceId}/projects/${p.project_id}`,
          testId: `palette-switch-project-${p.project_id}`,
          indent: true,
          haystack: haystackOf(p.name, p.slug ?? "", p.kind ?? "", "switch project"),
        });
      }
    }

    // Tenant admin — the tenant nav (unless it already is "Go to"), and the
    // tenant settings pages (search-only, they are a long list).
    if (nav.scope !== "tenant") {
      list.push(
        ...navRows(nav.tenantSections, {
          group: "tenant",
          groupLabel: "Tenant admin",
          testIdPrefix: "palette-tenant",
          shortcuts,
        }),
      );
    }
    list.push(
      ...navRows(nav.settingsSections, {
        group: "tenant",
        groupLabel: "Tenant admin settings",
        testIdPrefix: "palette-settings",
        shortcuts,
        searchOnly: true,
      }),
    );

    // Preferences — from the account menu config.
    const nextTheme = resolvedTheme === "dark" ? "light" : "dark";
    for (const entry of ACCOUNT_NAV) {
      if (entry.command === "comfortMode") continue; // lives in the account menu (per-device toggle)
      if (entry.command === "theme") {
        const label = `Switch to ${nextTheme} theme`;
        list.push({
          key: "pref:theme",
          group: "preferences",
          label,
          icon: entry.icon,
          run: () => setTheme(nextTheme),
          // Keeps the pre-W2-T6 test-id (from the old "Toggle theme (dark)" label).
          testId: `palette-action-toggle-theme-${nextTheme}`,
          haystack: haystackOf(label, "theme dark light mode preferences"),
        });
      } else if (entry.command === "shortcuts") {
        list.push({
          key: "pref:shortcuts",
          group: "preferences",
          label: entry.label,
          icon: entry.icon,
          shortcut: "?",
          run: () => {
            window.dispatchEvent(new CustomEvent("open-shortcut-legend"));
          },
          testId: `palette-action-${slug(entry.label)}`,
          haystack: haystackOf(entry.label, "hotkeys keys legend preferences"),
        });
      } else if (entry.command === "signOut") {
        list.push({
          key: "pref:sign-out",
          group: "preferences",
          label: entry.label,
          icon: entry.icon,
          run: () => signOut({ callbackUrl: "/login" }),
          testId: `palette-action-${slug(entry.label)}`,
          haystack: haystackOf(entry.label, "log out logout preferences"),
        });
      } else if (entry.href) {
        list.push({
          key: `pref:${entry.id}`,
          group: "preferences",
          label: entry.label,
          icon: entry.icon,
          href: entry.href,
          testId: `palette-pref-${entry.id}`,
          haystack: haystackOf(entry.label, "preferences passkey webauthn"),
        });
      }
    }

    // Danger zone — navigate-only, role-gated like the target control
    // (freeze = superadmin kill-switch; rotate = admin). The ellipsis signals
    // "opens the control".
    if (isSuperAdmin) {
      list.push({
        key: "danger:freeze",
        group: "danger",
        label: "Freeze tenant…",
        icon: Snowflake,
        href: "/tenant",
        testId: "palette-danger-freeze-tenant",
        haystack: haystackOf("Freeze tenant", "kill switch danger zone"),
      });
    }
    if (isAdmin) {
      list.push({
        key: "danger:rotate",
        group: "danger",
        label: "Rotate audit key…",
        icon: KeyRound,
        href: "/tenant/settings/audit-keys",
        testId: "palette-danger-rotate-audit-key",
        haystack: haystackOf("Rotate audit key", "signing danger zone"),
      });
    }
    return list;
  }, [
    nav, workspacesData, projectsData, workspaceId, tenantId, queryClient,
    resolvedTheme, setTheme, isAdmin, isSuperAdmin,
  ]);

  // ── Mount guard (avoid SSR mismatch) ────────────────────────────────────────
  useEffect(() => { setMounted(true); }, []);

  // ── Global ⌘K / Ctrl+K listener ─────────────────────────────────────────────
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        setOpen(prev => !prev);
      }
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  // ── Reset state on open ──────────────────────────────────────────────────────
  useEffect(() => {
    if (open) {
      setQuery("");
      setIdx(0);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  // ── Filtered rows, in group order ───────────────────────────────────────────
  const results = useMemo<PaletteItem[]>(() => {
    const q = query.trim();
    const filtered = items.filter((i) => (q ? matches(i, q) : !i.searchOnly));
    // One page row per destination: a page listed by two nav groups (e.g.
    // Security keys under Tenant admin and Preferences) appears once, in the
    // first. Verbs, switch targets and danger-zone shortcuts are never merged.
    const seen = new Set<string>();
    return GROUP_ORDER.flatMap((g) => filtered.filter((i) => i.group === g)).filter((i) => {
      if (!i.href || isActionItem(i) || !DEDUPED_GROUPS.has(i.group)) return true;
      if (seen.has(i.href)) return false;
      seen.add(i.href);
      return true;
    });
  }, [items, query]);

  // ── Global cross-workspace entity search ─────────────────────────
  // `useDeferredValue` debounces the input without a setTimeout — React
  // schedules the deferred update at low priority so rapid typing doesn't
  // fan out per-keystroke fetches. `staleTime: 5_000` adds extra coalescing
  // for repeated identical queries.
  const deferred = useDeferredValue(query);
  const { data: searchData, isLoading: searchLoading } = useQuery<SearchResponse>({
    queryKey: ["search", deferred],
    queryFn: () => api.search.query({ q: deferred, limit: 8 }),
    enabled: open && deferred.trim().length >= 2,
    staleTime: 5_000,
  });

  // Close the palette before navigating.
  const goNav = (path: string) => {
    setOpen(false);
    router.push(path);
  };

  // NAV-7 — run an ACTION row: close the palette first (so the focus trap is
  // torn down before any async work / redirect), then invoke `run()`. Awaits a
  // returned promise and surfaces failures via toast.
  const runAction = useCallback((item: PaletteItem) => {
    setOpen(false);
    if (!item.run) return;
    void (async () => {
      try {
        await item.run?.();
      } catch (err) {
        toast.error("Action failed", {
          description: err instanceof Error ? err.message : String(err),
        });
      }
    })();
  }, []);

  // NAV-7 — unified activation used by the click handler and the Enter key.
  const activateItem = useCallback(
    (item: PaletteItem) => {
      if (isActionItem(item)) {
        runAction(item);
        return;
      }
      if (item.href) {
        setOpen(false);
        router.push(item.href);
      }
    },
    [router, runAction],
  );

  // ── Unified keyboard-selectable list ───────────────────
  // Arrow keys + Enter walk both the static rows AND the entity-search rows
  // below. Search rows with `href: null` (results without a scope) stay
  // focusable but are no-ops on Enter, matching their disabled click.
  type NavTarget = { key: string; href: string | null; item?: PaletteItem };
  const flatNavTargets = useMemo<NavTarget[]>(() => {
    const targets: NavTarget[] = results.map(i => ({
      key: i.key,
      href: i.href ?? null,
      item: i,
    }));
    if (deferred.trim().length >= 2 && searchData) {
      for (const ws of searchData.results.workspaces ?? []) {
        targets.push({ key: `ws:${ws.workspace_id}`, href: `/workspaces/${ws.workspace_id}` });
      }
      for (const p of searchData.results.projects ?? []) {
        targets.push({
          key: `project:${p.project_id}`,
          href: `/workspaces/${p.workspace_id}/projects/${p.project_id}`,
        });
      }
      for (const a of searchData.results.agents ?? []) {
        targets.push({
          key: `agent:${a.agent_id}`,
          href: `/workspaces/${a.workspace_id}/projects/${a.project_id}`,
        });
      }
      for (const au of searchData.results.agent_users ?? []) {
        targets.push({
          key: `agent_user:${au.agent_user_id}`,
          href: au.workspace_id
            ? `/workspaces/${au.workspace_id}/projects/${au.project_id}/users/${au.agent_user_id}`
            : null,
        });
      }
      for (const ev of searchData.results.audit_ids ?? []) {
        targets.push({
          key: `audit:${ev.event_id}`,
          href: ev.workspace_id
            ? `/workspaces/${ev.workspace_id}/projects/${ev.project_id}/audit?event=${ev.event_id}`
            : null,
        });
      }
      // D4 — devices. workspace_id/project_id are nullable when the device
      // has no `agents` rows yet (pre-enrol / post-cleanup); disable click
      // in that case, mirroring the agent_user/audit handling above.
      for (const d of searchData.results.devices ?? []) {
        targets.push({
          key: `device:${d.device_id}`,
          href:
            d.workspace_id && d.project_id
              ? `/workspaces/${d.workspace_id}/projects/${d.project_id}/devices/${d.device_id}`
              : null,
        });
      }
      // D4 — alert rules. Tenant-wide rules carry NULL workspace_id /
      // project_id and have no per-project detail route; disable click.
      for (const r of searchData.results.alert_rules ?? []) {
        targets.push({
          key: `alert_rule:${r.rule_id}`,
          href:
            r.workspace_id && r.project_id
              ? `/workspaces/${r.workspace_id}/projects/${r.project_id}/alert-rules/${r.rule_id}`
              : null,
        });
      }
    }
    return targets;
  }, [results, deferred, searchData]);

  // Offset into `flatNavTargets` where the search-result rows begin.
  const searchOffset = results.length;

  // ── Keyboard navigation inside list ─────────────────────────────────────────
  const handleKey = useCallback((e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setIdx(i => Math.min(i + 1, flatNavTargets.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setIdx(i => Math.max(i - 1, 0));
    } else if (e.key === "Enter") {
      const target = flatNavTargets[activeIdx];
      if (!target) return;
      // Static row (nav OR action) → unified dispatcher. Search-result rows
      // have no `item` and stay navigate-only.
      if (target.item) {
        activateItem(target.item);
      } else if (target.href) {
        setOpen(false);
        router.push(target.href);
      }
    }
  }, [flatNavTargets, activeIdx, router, activateItem]);

  // Auto-scroll active item into view
  useEffect(() => {
    const el = listRef.current?.querySelector(`[data-idx="${activeIdx}"]`);
    el?.scrollIntoView({ block: "nearest" });
  }, [activeIdx]);

  // Reset activeIdx when query changes
  useEffect(() => { setIdx(0); }, [query]);

  // Clamp activeIdx when flatNavTargets shrinks.
  useEffect(() => {
    if (activeIdx >= flatNavTargets.length && flatNavTargets.length > 0) {
      setIdx(flatNavTargets.length - 1);
    }
  }, [activeIdx, flatNavTargets.length]);

  if (!mounted || !open) return null;

  const groupLabels: Record<GroupId, string> = {
    goto: "Go to",
    actions: "Actions",
    switch: "Switch",
    tenant: nav.scope === "tenant" ? "Tenant settings" : "Tenant admin",
    preferences: "Preferences",
    danger: "Danger zone",
  };
  const groups = GROUP_ORDER.filter((g) => results.some((i) => i.group === g));

  return (
    <div
      className="fixed inset-0 z-[200] flex items-start justify-center pt-[12vh]"
      data-testid="command-palette"
      data-scope={nav.scope ?? "global"}
    >
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-black/55 backdrop-blur-[3px]"
        onClick={() => setOpen(false)}
      />

      {/* Panel */}
      <div
        className="relative w-full max-w-[560px] mx-4 rounded-xl overflow-hidden
          bg-popover text-popover-foreground border border-border shadow-2xl
          flex flex-col max-h-[560px]
          animate-in fade-in-0 zoom-in-95 duration-150"
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onKeyDown={handleKey}
      >
        {/* Search row */}
        <div className="flex items-center gap-3 px-4 py-3 border-b border-border">
          <Search className="size-4 text-fg-tertiary shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="Search pages, settings…"
            aria-label="Search pages, settings and actions"
            className="flex-1 bg-transparent text-body text-foreground placeholder:text-fg-tertiary
              outline-none caret-primary"
          />
          <kbd className="shrink-0 rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-meta text-fg-tertiary">
            esc
          </kbd>
        </div>

        {/* Results — aria-live so result / no-result changes are announced as
            the operator types (ENT-9 live-region audit). */}
        <div
          ref={listRef}
          className="overflow-y-auto overscroll-contain py-2"
          role="status"
          aria-live="polite"
        >
          {results.length === 0 ? (
            <p className="px-4 py-10 text-center text-body text-fg-tertiary">
              No pages match &ldquo;{query}&rdquo;
            </p>
          ) : (
            groups.map(group => {
              const rows = results.filter(i => i.group === group);
              return (
                <div key={group} data-testid={`palette-group-${group}`}>
                  <p className={sectionHeaderCls}>{groupLabels[group]}</p>
                  {rows.map(item => {
                    const idx = results.indexOf(item);
                    return (
                      <PaletteRow
                        key={item.key}
                        item={item}
                        active={idx === activeIdx}
                        dataIdx={idx}
                        onHover={() => setIdx(idx)}
                        onClick={() => activateItem(item)}
                      />
                    );
                  })}
                </div>
              );
            })
          )}

          {/* Global entity search. Fires only when the query has ≥ 2 chars.
              Arrow keys + Enter walk both the static rows above AND the
              search rows below via the shared `flatNavTargets` index —
              `searchOffset` is the start of the search slice. Rows with no
              resolvable href stay focusable but Enter is a no-op there. */}
          {deferred.trim().length >= 2 && (() => {
            let searchIdx = searchOffset;
            return (
              <div data-testid="global-search-section" className="border-t border-border mt-1 pt-1">
                {searchLoading && (
                  <div className="px-4 py-2 text-body text-fg-tertiary">Searching…</div>
                )}

                {searchData?.results.workspaces && searchData.results.workspaces.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>Workspaces</div>
                    {searchData.results.workspaces.map(ws => {
                      const idx = searchIdx++;
                      return (
                        <button
                          key={ws.workspace_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => goNav(`/workspaces/${ws.workspace_id}`)}
                          data-testid={`global-search-workspace-${ws.slug}`}
                        >
                          <Building2 className={itemIconCls} />
                          <span className="flex-1">{ws.name}</span>
                          {ws.my_role && <span className={itemTrailingCls}>{humanizeRole(ws.my_role)}</span>}
                        </button>
                      );
                    })}
                  </>
                )}

                {searchData?.results.projects && searchData.results.projects.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>Projects</div>
                    {searchData.results.projects.map(p => {
                      const idx = searchIdx++;
                      return (
                        <button
                          key={p.project_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => goNav(`/workspaces/${p.workspace_id}/projects/${p.project_id}`)}
                          data-testid={`global-search-project-${p.project_id}`}
                        >
                          <FolderKanban className={itemIconCls} />
                          <span className="flex-1">{p.name}</span>
                          {p.archetype && <span className={itemTrailingCls}>{humanizeIdentifier(p.archetype)}</span>}
                        </button>
                      );
                    })}
                  </>
                )}

                {searchData?.results.agents && searchData.results.agents.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>Agents</div>
                    {searchData.results.agents.map(a => {
                      const idx = searchIdx++;
                      return (
                        <button
                          key={a.agent_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => goNav(`/workspaces/${a.workspace_id}/projects/${a.project_id}`)}
                          data-testid={`global-search-agent-${a.agent_id}`}
                        >
                          <Bot className={itemIconCls} />
                          <span className="flex-1">{a.name}</span>
                        </button>
                      );
                    })}
                  </>
                )}

                {searchData?.results.agent_users && searchData.results.agent_users.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>End users</div>
                    {searchData.results.agent_users.map(au => {
                      // workspace_id may be absent. Disable click — keep the
                      // row visible so operators can still see the user.
                      const target = au.workspace_id
                        ? `/workspaces/${au.workspace_id}/projects/${au.project_id}/users/${au.agent_user_id}`
                        : null;
                      const idx = searchIdx++;
                      return (
                        <button
                          key={au.agent_user_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => { if (target) goNav(target); }}
                          disabled={target === null}
                          title={target === null ? "This user isn't linked to a project yet" : undefined}
                          data-testid={`global-search-user-${au.agent_user_id}`}
                        >
                          <User className={itemIconCls} />
                          <span className="flex-1">{au.canonical_user_id}</span>
                        </button>
                      );
                    })}
                  </>
                )}

                {searchData?.results.audit_ids && searchData.results.audit_ids.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>Events</div>
                    {searchData.results.audit_ids.map(e => {
                      const target = e.workspace_id
                        ? `/workspaces/${e.workspace_id}/projects/${e.project_id}/audit?event=${e.event_id}`
                        : null;
                      const idx = searchIdx++;
                      return (
                        <button
                          key={e.event_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => { if (target) goNav(target); }}
                          disabled={target === null}
                          title={target === null ? "This event isn't linked to a project" : undefined}
                          data-testid={`global-search-audit-${e.event_id}`}
                        >
                          <Activity className={itemIconCls} />
                          <code className="font-mono text-meta text-fg-secondary">{e.event_id.slice(0, 8)}</code>
                          <span className="ml-2 text-meta text-fg-tertiary">{formatWithTz(e.ts, "local")}</span>
                        </button>
                      );
                    })}
                  </>
                )}

                {/* D4 — Devices. workspace_id/project_id nullable when the
                    device has no `agents` rows yet (pre-enrol / post-cleanup);
                    disabled in that case. Hostname falls back to device_id
                    when empty. */}
                {searchData?.results.devices && searchData.results.devices.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>Devices</div>
                    {searchData.results.devices.map(d => {
                      const target =
                        d.workspace_id && d.project_id
                          ? `/workspaces/${d.workspace_id}/projects/${d.project_id}/devices/${d.device_id}`
                          : null;
                      const idx = searchIdx++;
                      const label = d.machine_hostname || d.device_id;
                      return (
                        <button
                          key={d.device_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => { if (target) goNav(target); }}
                          disabled={target === null}
                          title={target === null ? "Device not yet associated with a project" : undefined}
                          data-testid={`global-search-device-${d.device_id}`}
                        >
                          <Server className={itemIconCls} />
                          <span className="flex-1">{label}</span>
                        </button>
                      );
                    })}
                  </>
                )}

                {/* D4 — Alert rules. Tenant-wide rules carry NULL scope IDs
                    and have no per-project detail route; disabled then. */}
                {searchData?.results.alert_rules && searchData.results.alert_rules.length > 0 && (
                  <>
                    <div className={sectionHeaderCls}>Alert rules</div>
                    {searchData.results.alert_rules.map(r => {
                      const target =
                        r.workspace_id && r.project_id
                          ? `/workspaces/${r.workspace_id}/projects/${r.project_id}/alert-rules/${r.rule_id}`
                          : null;
                      const idx = searchIdx++;
                      return (
                        <button
                          key={r.rule_id}
                          type="button"
                          data-idx={idx}
                          onMouseEnter={() => setIdx(idx)}
                          className={cn(itemBtnCls, idx === activeIdx && activeRowCls)}
                          onClick={() => { if (target) goNav(target); }}
                          disabled={target === null}
                          title={target === null ? "Tenant-wide rule (no project detail page)" : undefined}
                          data-testid={`global-search-alert-rule-${r.rule_id}`}
                        >
                          <BellRing className={itemIconCls} />
                          <span className="flex-1">{r.name}</span>
                        </button>
                      );
                    })}
                  </>
                )}

                {searchData && searchData.total === 0 && !searchLoading && (
                  <div className="px-4 py-2 text-body text-fg-tertiary">
                    No results for &ldquo;{deferred}&rdquo;.
                  </div>
                )}
              </div>
            );
          })()}
        </div>

        {/* Footer */}
        <div className="flex items-center gap-4 px-4 py-2.5 border-t border-border text-meta text-fg-tertiary">
          <span>↑↓ to move</span>
          <span className="flex items-center gap-1.5">
            <CornerDownLeft className="size-3" />Enter to open
          </span>
          <span className="ml-auto">Esc to close</span>
        </div>
      </div>
    </div>
  );
}

// ── Individual row ─────────────────────────────────────────────────────────────
function PaletteRow({
  item, active, dataIdx, onHover, onClick,
}: {
  item: PaletteItem;
  active: boolean;
  dataIdx: number;
  onHover: () => void;
  onClick: () => void;
}) {
  const Icon = item.icon;
  const action = isActionItem(item);
  const disabled = item.disabledReason !== undefined;
  return (
    <button
      type="button"
      data-idx={dataIdx}
      data-testid={item.testId}
      data-state={disabled ? "disabled" : undefined}
      onMouseEnter={onHover}
      onClick={onClick}
      title={item.disabledReason}
      className={cn(
        itemBtnCls,
        item.indent && "pl-10",
        active && activeRowCls,
        disabled && "text-fg-tertiary",
      )}
    >
      <Icon className={cn(itemIconCls, active && !disabled && "text-primary")} />

      <span className="min-w-0 truncate">{item.label}</span>
      {item.context && (
        <span className="min-w-0 truncate text-meta text-fg-tertiary">{item.context}</span>
      )}
      <span className="flex-1" />

      {/* NAV-7 — action rows read as verbs: a Zap marker distinguishes them
          from navigation destinations. */}
      {action && <Zap className="size-3 shrink-0 text-fg-tertiary" aria-hidden />}

      {item.shortcut && (
        <kbd className="shrink-0 font-mono text-meta text-fg-tertiary">{item.shortcut}</kbd>
      )}

      {active && <ArrowRight className="size-3.5 shrink-0 text-primary" />}
    </button>
  );
}

// ── Trigger hint (used in header) ─────────────────────────────────────────────
export function CommandPaletteTrigger() {
  const [isMac, setIsMac] = useState(false);
  useEffect(() => {
    setIsMac(/Mac|iPhone|iPad/.test(navigator.userAgent));
  }, []);

  return (
    <button
      onClick={() => {
        window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", metaKey: true, bubbles: true }));
      }}
      className="flex items-center gap-1.5 px-2 py-1 rounded-md text-body
        text-fg-tertiary hover:text-fg-secondary
        border border-border hover:border-border/70
        bg-transparent hover:bg-accent/40
        transition-all duration-150 cursor-pointer"
      aria-label="Open command palette"
    >
      <Search className="size-3" />
      <span>Search</span>
      <kbd className="ml-1 text-body font-mono opacity-60" suppressHydrationWarning>
        {isMac ? "⌘K" : "Ctrl+K"}
      </kbd>
    </button>
  );
}
