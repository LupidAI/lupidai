"use client";

/**
 * LupiShell — the always-visible, scope-aware sidebar + content column
 * (UX_OVERHAUL_PLAN §3a, Principle 5, W2-T2).
 *
 * The pre-W2 floating "blister" rail, its hover zones, flyouts and the
 * account footer are gone. The sidebar is always rendered: 240px expanded
 * (icon + label + sentence-case section headers) or 56px collapsed (icons
 * with tooltips); below 768px it renders inside a Sheet driven by
 * `mobileOpen` from `LupiShellProvider`. ⌘B toggles expanded/collapsed.
 *
 * Content comes from the one nav config (`lib/nav/config.ts`) through
 * `resolveNav`: PROJECT_NAV on project routes, WORKSPACE_NAV (plus the
 * workspace's projects) on workspace routes, TENANT_NAV on `/tenant/*`,
 * and, everywhere else (no workspace in context), the shell destinations
 * (SHELL_NAV: Workspaces, Tenant admin) plus a short "Recent workspaces"
 * list. Badges come from the existing badge hooks via `badgeKey`: the hooks
 * supply count AND tone per key (`byKey`), read defensively here.
 */

import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowLeftRight, Building2, Check, Loader2, Lock,
  PanelLeftClose, PanelLeftOpen, Search, ShieldAlert, X,
} from "lucide-react";
import { LupidLogo } from "@/components/lupid-logo";
import {
  Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle,
} from "@/components/ui/dialog";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { useAuth } from "@/hooks/use-auth";
import { useActiveScope } from "@/hooks/use-active-scope";
import { useEffectiveActions } from "@/hooks/use-effective-actions";
import { useProjectBadgesQuery } from "@/hooks/use-project-badges-query";
import { useSessionIdle } from "@/hooks/use-session-idle";
import {
  navBadgeFor,
  useWorkspaceBadgesQuery,
  type NavBadge,
  type NavBadgeMap,
} from "@/hooks/use-workspace-badges-query";
import { api } from "@/lib/api";
import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons";
import { readLastWorkspaceClient } from "@/lib/nav/last-workspace";
import { activeItem, resolveNav } from "@/lib/nav/resolve";
import type {
  NavResolveCtx, ResolvedNavItem, ResolvedNavSection,
} from "@/lib/nav/types";
import type { DashboardRole, Project, ProjectKind, Workspace } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLupiShell } from "@/components/lupi-shell-context";

// ── Constants ────────────────────────────────────────────────────────────────

export const SIDEBAR_EXPANDED_W = 240;
export const SIDEBAR_COLLAPSED_W = 56;

/** How many workspaces the global-scope body lists under "Recent workspaces". */
const RECENT_WORKSPACES_MAX = 5;

/** What the badge hooks return per scope: count + tone per nav `badgeKey`. */
type ScopeBadges = { byKey?: NavBadgeMap } | undefined;

function projectKindIcon(kind: ProjectKind | undefined) {
  if (kind === "endpoint") return ENTITY_ICONS.device;
  if (kind === "infra") return PLANE_ICONS.infra;
  return ENTITY_ICONS.agent;
}

// ── Rows ─────────────────────────────────────────────────────────────────────

function BadgePill({ badge, collapsed }: { badge: NavBadge; collapsed: boolean }) {
  if (badge.count <= 0) return null;
  const toneClass =
    badge.tone === "danger"
      ? "bg-status-danger-bg text-status-danger-fg"
      : badge.tone === "warn"
        ? "bg-status-warn-bg text-status-warn-fg"
        : "bg-surface-2 text-fg-secondary";
  if (collapsed) {
    return (
      <span
        aria-hidden
        data-testid="nav-badge-dot"
        data-tone={badge.tone}
        className={cn(
          "absolute top-1.5 right-1.5 size-1.5 rounded-full",
          badge.tone === "danger" ? "bg-status-danger-fg" : badge.tone === "warn" ? "bg-status-warn-fg" : "bg-fg-tertiary",
        )}
      />
    );
  }
  return (
    <span
      data-testid="nav-badge"
      data-tone={badge.tone}
      className={cn(
        "ml-auto inline-flex h-[18px] min-w-[20px] items-center justify-center rounded-full px-1.5 text-eyebrow font-medium tabular-nums",
        toneClass,
      )}
    >
      {badge.count > 99 ? "99+" : badge.count}
    </span>
  );
}

type RowProps = {
  id: string;
  testId: string;
  label: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
  href: string;
  active: boolean;
  collapsed: boolean;
  badge?: NavBadge;
  disabledReason?: string;
  /** A disabled row's `href` points at the Add-ons page that turns it on. */
  opensAddOns?: boolean;
  onNavigate?: () => void;
  extraTestIdWrapper?: string;
};

/**
 * One sidebar row. Active = `bg-surface-2` + 2px copper bar + `aria-current`.
 * A disabled row (add-on off) is muted with a lock icon — trailing the label
 * when expanded, overlaid on the icon's corner when collapsed (so "disabled"
 * never reads as merely "slightly muted" on the 56px rail); its tooltip gives
 * the reason and the row itself links to where the add-on is turned on.
 *
 * Base UI tooltips set no `aria-describedby`, so the reason (and the fact that
 * the row opens Add-ons rather than the page its label names) is also put in
 * the link's accessible name: an sr-only span when expanded, and folded into
 * the `aria-label` when collapsed (which would otherwise override it) — the
 * same contract as `SectionTabs`' disabled tabs.
 */
function NavRow({
  id, testId, label, icon: Icon, href, active, collapsed, badge, disabledReason, opensAddOns, onNavigate, extraTestIdWrapper,
}: RowProps) {
  const disabled = disabledReason != null;
  // Spoken after the label: "Activity — Turn on the Audit add-on. Opens Add-ons."
  const srDescription = disabled ? `${disabledReason}.${opensAddOns ? " Opens Add-ons." : ""}` : undefined;
  const link = (
    <Link
      href={href}
      onClick={onNavigate}
      aria-current={active ? "page" : undefined}
      aria-disabled={disabled || undefined}
      aria-label={collapsed ? (srDescription ? `${label} — ${srDescription}` : label) : undefined}
      data-testid={testId}
      data-nav-id={id}
      data-state={disabled ? "disabled" : active ? "active" : "idle"}
      className={cn(
        "relative flex items-center rounded-md text-body transition-colors duration-150 outline-none",
        "focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-sidebar",
        collapsed ? "size-9 justify-center mx-auto" : "h-8 w-full gap-2.5 pl-2.5 pr-2",
        active
          ? "bg-surface-2 text-foreground font-medium"
          : disabled
            ? "text-fg-tertiary hover:bg-sidebar-accent"
            : "text-fg-secondary hover:bg-sidebar-accent hover:text-foreground",
      )}
    >
      {active && (
        <span
          aria-hidden
          data-testid="nav-active-bar"
          className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-r bg-primary"
        />
      )}
      <Icon className="size-4 shrink-0" strokeWidth={active ? 2 : 1.75} />
      {!collapsed && <span className="flex-1 truncate">{label}</span>}
      {!collapsed && disabled && <Lock className="size-3.5 shrink-0 text-fg-tertiary" aria-hidden />}
      {!collapsed && srDescription && (
        <span className="sr-only" data-testid="nav-disabled-reason">{` — ${srDescription}`}</span>
      )}
      {collapsed && disabled && (
        <span
          aria-hidden
          data-testid="nav-lock-overlay"
          className="absolute bottom-1 right-1 flex size-3.5 items-center justify-center rounded-full bg-sidebar ring-1 ring-sidebar-border"
        >
          <Lock className="size-2.5 text-fg-tertiary" strokeWidth={2} />
        </span>
      )}
      {badge && <BadgePill badge={badge} collapsed={collapsed} />}
    </Link>
  );

  const needsTooltip = collapsed || disabled;
  const body = needsTooltip ? (
    <Tooltip>
      <TooltipTrigger render={link} />
      <TooltipContent side="right">
        {collapsed && <span>{label}</span>}
        {disabled && (
          <span className={collapsed ? "ml-1 text-background/80" : undefined}>
            {collapsed ? "· " : ""}{disabledReason}{opensAddOns ? " — opens Add-ons" : ""}
          </span>
        )}
      </TooltipContent>
    </Tooltip>
  ) : link;

  return <li data-testid={extraTestIdWrapper}>{body}</li>;
}

function SectionHeader({ label, collapsed }: { label?: string; collapsed: boolean }) {
  if (collapsed) {
    return <div aria-hidden className="mx-auto my-1.5 h-px w-6 bg-sidebar-border" />;
  }
  if (!label) return <div aria-hidden className="h-2" />;
  return (
    <h3 className="px-2.5 pb-1 pt-3 text-meta font-medium text-fg-tertiary">{label}</h3>
  );
}

// ── Scope-specific nav lists ─────────────────────────────────────────────────

type NavListProps = {
  sections: ReadonlyArray<ResolvedNavSection>;
  pathname: string;
  collapsed: boolean;
  /**
   * Badge-hook result (`{byKey}`) for this scope, or nothing. Read through
   * the hooks' own `navBadgeFor`, so "zero means no badge" has one home and
   * a missing `byKey` simply shows no badge.
   */
  badges?: ScopeBadges;
  /**
   * Landmark name. Each `<nav>` in the sidebar gets a distinct one (the
   * scope's name, or "Global" for the fixed bottom group) so screen readers
   * never list two landmarks called the same thing.
   */
  ariaLabel: string;
  onNavigate?: () => void;
  /** Rows rendered at the top of the section flagged `dynamic: "projects"`. */
  projectRows?: React.ReactNode;
};

function badgeFor(item: ResolvedNavItem, badges: ScopeBadges): NavBadge | undefined {
  // The tone is the hook's decision (e.g. approvals go red when the oldest is
  // overdue), never a renderer-side constant; `null` (no key / 0) → no pill.
  return navBadgeFor(badges, item.item.badgeKey) ?? undefined;
}

function NavList({ sections, pathname, collapsed, badges, ariaLabel, onNavigate, projectRows }: NavListProps) {
  const active = useMemo(() => activeItem(pathname, sections), [pathname, sections]);
  return (
    <nav aria-label={ariaLabel} className="flex flex-col">
      {sections.map((section, si) => {
        const rows = section.items.filter((i) => i.state !== "hidden");
        const hasProjects = section.dynamic === "projects" && projectRows != null;
        if (rows.length === 0 && !hasProjects) return null;
        return (
          <div key={section.id} data-testid={`nav-section-${section.id}`}>
            {(si > 0 || section.label) && <SectionHeader label={section.label} collapsed={collapsed} />}
            <ul className={cn("flex flex-col gap-px", collapsed ? "items-center" : "")}>
              {hasProjects && projectRows}
              {rows.map((item) => (
                <NavRow
                  key={item.id}
                  id={item.id}
                  testId={item.item.legacyTestId ?? `nav-item-${item.id}`}
                  label={item.item.label}
                  icon={item.item.icon}
                  href={item.state === "disabled" && item.enableHref ? item.enableHref : item.href}
                  opensAddOns={item.state === "disabled" && item.enableHref != null}
                  active={active?.item.id === item.id}
                  collapsed={collapsed}
                  badge={badgeFor(item, badges)}
                  disabledReason={item.state === "disabled" ? item.disabledReason ?? "Unavailable" : undefined}
                  onNavigate={onNavigate}
                  extraTestIdWrapper={item.id === "approvals" ? "sidebar-approvals-link" : undefined}
                />
              ))}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}

type ScopeNavProps = {
  pathname: string;
  collapsed: boolean;
  role: DashboardRole | null | undefined;
  onNavigate?: () => void;
};

function WorkspaceNav({ ws, pathname, collapsed, role, onNavigate }: ScopeNavProps & { ws: string }) {
  const { actions } = useEffectiveActions({ kind: "workspace", id: ws });
  const { data: badgeData } = useWorkspaceBadgesQuery(ws);
  const { data: projectsData } = useQuery({
    queryKey: ["workspaces", ws, "projects"],
    queryFn: () => api.projects.list(ws),
    staleTime: 30_000,
  });

  const sections = useMemo(() => {
    const ctx: NavResolveCtx = { ws, actions, role };
    return resolveNav("workspace", ctx);
  }, [ws, actions, role]);

  const projects: ReadonlyArray<Project> = projectsData?.projects ?? [];
  const projectRows = projects.map((p) => {
    const href = `/workspaces/${ws}/projects/${p.project_id}`;
    return (
      <NavRow
        key={p.project_id}
        id={`project-${p.project_id}`}
        testId={`nav-project-${p.project_id}`}
        label={p.name}
        icon={projectKindIcon(p.kind)}
        href={href}
        active={pathname === href || pathname.startsWith(href + "/")}
        collapsed={collapsed}
        onNavigate={onNavigate}
      />
    );
  });

  return (
    <NavList
      sections={sections}
      pathname={pathname}
      collapsed={collapsed}
      badges={badgeData}
      ariaLabel="Workspace"
      onNavigate={onNavigate}
      projectRows={projectRows}
    />
  );
}

function ProjectNav({
  ws, p, project, pathname, collapsed, role, onNavigate,
}: ScopeNavProps & { ws: string; p: string; project: Project | undefined }) {
  const { actions } = useEffectiveActions({ kind: "project", id: p });
  const { data: addons } = useQuery({
    queryKey: ["project", p, "addons", "effective"],
    queryFn: () => api.addons.getEffective(p),
    staleTime: 30_000,
  });
  const { data: badgeData } = useProjectBadgesQuery(ws, p, project?.agent_id ?? null);

  const kind: ProjectKind | undefined = project ? (project.kind ?? "agent") : undefined;
  const sections = useMemo(() => {
    const ctx: NavResolveCtx = { ws, p, kind, effectiveAddons: addons, actions, role };
    return resolveNav("project", ctx);
  }, [ws, p, kind, addons, actions, role]);

  return (
    <NavList
      sections={sections}
      pathname={pathname}
      collapsed={collapsed}
      badges={badgeData}
      ariaLabel="Project"
      onNavigate={onNavigate}
    />
  );
}

function TenantNav({ pathname, collapsed, role, onNavigate }: ScopeNavProps) {
  const sections = useMemo(() => resolveNav("tenant", { actions: undefined, role }), [role]);
  return (
    <NavList sections={sections} pathname={pathname} collapsed={collapsed} ariaLabel="Tenant admin" onNavigate={onNavigate} />
  );
}

const subscribeNoop = () => () => {};
const getNullSnapshot = (): string | null => null;

/**
 * Global scope (`/workspaces`, `/workspaces/new`, `/onboarding`, …): no
 * workspace is in context, so instead of an empty column the body holds the
 * shell destinations (All workspaces, Tenant admin for admin+) and a short
 * "Recent workspaces" list, the last-visited workspace first. The list reuses
 * the workspace switcher's query (same key, so it is a cache hit) — no new API.
 * When this renders, the fixed bottom group is omitted (its rows live here).
 */
function GlobalNav({
  shellSections, pathname, collapsed, onNavigate,
}: { shellSections: ReadonlyArray<ResolvedNavSection> } & Omit<ScopeNavProps, "role">) {
  const { data } = useQuery({
    queryKey: ["workspaces", "list", "switcher"],
    queryFn: () => api.workspaces.list({ include: "member" }),
    staleTime: 60_000,
  });
  // Cookie/localStorage read: `null` on the server and during hydration, so
  // the list order never mismatches between the SSR and client renders.
  const lastWs = useSyncExternalStore(subscribeNoop, readLastWorkspaceClient, getNullSnapshot);

  const recent = useMemo<ReadonlyArray<Workspace>>(() => {
    const all: ReadonlyArray<Workspace> = data?.workspaces ?? [];
    const last = lastWs ? all.find((w) => w.workspace_id === lastWs) : undefined;
    const rest = all.filter((w) => w.workspace_id !== last?.workspace_id);
    return (last ? [last, ...rest] : rest).slice(0, RECENT_WORKSPACES_MAX);
  }, [data, lastWs]);

  return (
    <>
      <NavList sections={shellSections} pathname={pathname} collapsed={collapsed} ariaLabel="Global" onNavigate={onNavigate} />
      {recent.length > 0 && (
        <nav aria-label="Recent workspaces" data-testid="nav-recent-workspaces" className="flex flex-col">
          <SectionHeader label="Recent workspaces" collapsed={collapsed} />
          <ul className={cn("flex flex-col gap-px", collapsed ? "items-center" : "")}>
            {recent.map((w) => {
              const href = `/workspaces/${w.workspace_id}`;
              return (
                <NavRow
                  key={w.workspace_id}
                  id={`recent-workspace-${w.workspace_id}`}
                  testId={`nav-recent-workspace-${w.workspace_id}`}
                  label={w.name}
                  icon={ENTITY_ICONS.workspace}
                  href={href}
                  active={pathname === href || pathname.startsWith(href + "/")}
                  collapsed={collapsed}
                  onNavigate={onNavigate}
                />
              );
            })}
          </ul>
        </nav>
      )}
    </>
  );
}

// ── Scope header ─────────────────────────────────────────────────────────────

function ScopeLink({
  href, label, icon: Icon, collapsed, testId, loading, secondary, onNavigate,
}: {
  href: string; label: string | undefined; icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
  collapsed: boolean; testId: string; loading?: boolean; secondary?: boolean; onNavigate?: () => void;
}) {
  const link = (
    <Link
      href={href}
      onClick={onNavigate}
      data-testid={testId}
      aria-label={collapsed ? label : undefined}
      className={cn(
        "flex items-center rounded-md transition-colors duration-150 hover:bg-sidebar-accent outline-none",
        "focus-visible:ring-2 focus-visible:ring-ring",
        collapsed ? "size-9 justify-center mx-auto" : "h-8 gap-2 px-2.5",
        secondary ? "text-fg-tertiary text-meta" : "text-foreground text-body font-medium",
      )}
    >
      <Icon className={cn("shrink-0", secondary ? "size-3.5" : "size-4")} strokeWidth={1.75} />
      {!collapsed && (
        loading ? (
          <span data-testid={`${testId}-skeleton`} className="h-3 w-24 animate-pulse rounded bg-surface-2" />
        ) : (
          <span className="truncate">{label}</span>
        )
      )}
    </Link>
  );
  if (!collapsed) return link;
  return (
    <Tooltip>
      <TooltipTrigger render={link} />
      <TooltipContent side="right">{label ?? "…"}</TooltipContent>
    </Tooltip>
  );
}

// ── Sidebar body (shared by the aside and the mobile Sheet) ──────────────────

function SidebarContent({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const { mode, toggleMode } = useLupiShell();
  const { scope, pathname, workspaceId, projectId } = useActiveScope();
  const { user, role, isPlatformRole } = useAuth();

  const { data: workspace, isLoading: wsLoading } = useQuery({
    queryKey: ["workspaces", workspaceId],
    queryFn: () => api.workspaces.get(workspaceId as string),
    enabled: workspaceId != null,
    staleTime: 30_000,
  });
  const { data: project, isLoading: projectLoading } = useQuery({
    queryKey: ["projects", workspaceId, projectId],
    queryFn: () => api.projects.get(workspaceId as string, projectId as string),
    enabled: workspaceId != null && projectId != null,
    staleTime: 30_000,
  });

  const shellSections = useMemo(() => resolveNav("shell", { actions: undefined, role }), [role]);

  // A real (UUID) workspace is in context. `scope` alone is not enough: on
  // `/workspaces/<ws>/projects/new` the scope is "project" but there is no
  // project id, and on `/workspaces/new` the scope is "workspace" with no
  // workspace id. The body, the scope header and the bottom group all key off
  // this ONE value so they can never disagree (a disagreement rendered the
  // Global list twice: in the body AND the bottom group).
  const inWorkspace = (scope === "workspace" || scope === "project") && workspaceId != null;
  const inProject = inWorkspace && scope === "project" && projectId != null;

  const scoped: React.ReactNode = (() => {
    if (inProject) {
      return (
        <ProjectNav ws={workspaceId} p={projectId} project={project} pathname={pathname} collapsed={collapsed} role={role} onNavigate={onNavigate} />
      );
    }
    if (inWorkspace) {
      // Includes `/projects/new`: the workspace's nav (with its project list
      // and "New project" row) is the right surround for creating a project.
      return <WorkspaceNav ws={workspaceId} pathname={pathname} collapsed={collapsed} role={role} onNavigate={onNavigate} />;
    }
    if (scope === "tenant") {
      return <TenantNav pathname={pathname} collapsed={collapsed} role={role} onNavigate={onNavigate} />;
    }
    return <GlobalNav shellSections={shellSections} pathname={pathname} collapsed={collapsed} onNavigate={onNavigate} />;
  })();
  // Global scope (no workspace in context, not tenant admin): the shell rows
  // moved into the body, so the fixed bottom group would only duplicate them.
  const showBottomGroup = inWorkspace || scope === "tenant";

  const showScopeHeader = inWorkspace;

  return (
    <TooltipProvider delay={200}>
      <div className="flex h-full min-h-0 flex-col text-sidebar-foreground">
        {/* Logo + collapse toggle */}
        <div className={cn("flex h-12 shrink-0 items-center", collapsed ? "flex-col justify-center gap-0 px-0" : "gap-2 px-3")}>
          <Link
            href="/"
            aria-label="Home"
            onClick={onNavigate}
            className={cn(
              "flex items-center gap-2 rounded-sm outline-none hover:opacity-80",
              "focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-sidebar",
              collapsed && "mx-auto",
            )}
          >
            <LupidLogo style={{ width: 22, height: 22 }} />
            {!collapsed && <span className="text-body font-semibold tracking-tight">Lupid</span>}
          </Link>
          {!collapsed && (
            <button
              type="button"
              onClick={toggleMode}
              aria-label={mode === "expanded" ? "Collapse sidebar" : "Expand sidebar"}
              title={mode === "expanded" ? "Collapse sidebar (⌘B)" : "Expand sidebar (⌘B)"}
              data-testid="sidebar-toggle"
              className="ml-auto flex size-7 items-center justify-center rounded-md text-fg-tertiary transition-colors duration-150 hover:bg-sidebar-accent hover:text-foreground"
            >
              {mode === "expanded"
                ? <PanelLeftClose className="size-4" strokeWidth={1.75} />
                : <PanelLeftOpen className="size-4" strokeWidth={1.75} />}
            </button>
          )}
        </div>
        {collapsed && (
          <button
            type="button"
            onClick={toggleMode}
            aria-label="Expand sidebar"
            title="Expand sidebar (⌘B)"
            data-testid="sidebar-toggle"
            className="mx-auto mb-1 flex size-7 items-center justify-center rounded-md text-fg-tertiary transition-colors duration-150 hover:bg-sidebar-accent hover:text-foreground"
          >
            <PanelLeftOpen className="size-4" strokeWidth={1.75} />
          </button>
        )}

        {/* Scope header: workspace, then project */}
        {showScopeHeader && (
          <div
            data-testid="sidebar-scope"
            className={cn("flex shrink-0 flex-col border-b border-sidebar-border pb-2", collapsed ? "items-center gap-px px-0" : "gap-px px-2")}
          >
            <ScopeLink
              href={`/workspaces/${workspaceId}`}
              label={workspace?.name}
              icon={ENTITY_ICONS.workspace}
              collapsed={collapsed}
              testId="sidebar-scope-workspace"
              loading={wsLoading && !workspace}
              secondary={scope === "project"}
              onNavigate={onNavigate}
            />
            {scope === "project" && projectId && (
              <ScopeLink
                href={`/workspaces/${workspaceId}/projects/${projectId}`}
                label={project?.name}
                icon={projectKindIcon(project?.kind ?? (project ? "agent" : undefined))}
                collapsed={collapsed}
                testId="sidebar-scope-project"
                loading={projectLoading && !project}
                onNavigate={onNavigate}
              />
            )}
          </div>
        )}
        {scope === "tenant" && (
          <div
            data-testid="sidebar-scope"
            className={cn("flex shrink-0 items-center border-b border-sidebar-border pb-2", collapsed ? "justify-center px-0" : "px-2")}
          >
            <ScopeLink
              href="/tenant"
              label="Tenant admin"
              icon={ENTITY_ICONS.tenant}
              collapsed={collapsed}
              testId="sidebar-scope-tenant"
              onNavigate={onNavigate}
            />
          </div>
        )}

        {/* G2 + RBAC-03c: cross-tenant switcher — platform operators only. */}
        {isPlatformRole && user && <TenantSwitcher homeTenantId={user.tenant_id} collapsed={collapsed} />}

        {/* Scoped nav */}
        <div className={cn("min-h-0 flex-1 overflow-y-auto overflow-x-hidden py-2", collapsed ? "px-0" : "px-2")}>
          {scoped}
        </div>

        {/* Fixed bottom group (only when a scope is in context; see GlobalNav) */}
        {showBottomGroup && (
          <div className={cn("shrink-0 border-t border-sidebar-border py-2", collapsed ? "px-0" : "px-2")} data-testid="sidebar-bottom-group">
            <NavList sections={shellSections} pathname={pathname} collapsed={collapsed} ariaLabel="Global" onNavigate={onNavigate} />
          </div>
        )}
      </div>
    </TooltipProvider>
  );
}

// ── G2: super-admin/support cross-tenant switcher ────────────────────────────
// A platform operator (superadmin / support) can operate the console *inside*
// any tenant. Selecting a tenant sets the `lupid_acting_tenant` cookie, which
// proxy.ts signs into the operator HMAC so the backend resolves + authorizes
// (G1 super-admin short-circuit) within that tenant. Non-platform roles never
// see this control and the cookie is ignored for them in proxy.ts.

const ACTING_TENANT_COOKIE = "lupid_acting_tenant";

function readActingTenantCookie(): string | null {
  if (typeof document === "undefined") return null;
  const m = document.cookie.match(/(?:^|;\s*)lupid_acting_tenant=([^;]+)/);
  return m ? decodeURIComponent(m[1]!) : null;
}

function setActingTenantCookie(tenantId: string): void {
  // Not httpOnly: the client sets it. Carries no secret — only a tenant UUID
  // the platform operator is already authorized to act in. SameSite=Lax so it
  // rides same-site navigations/fetches that go through proxy.ts.
  document.cookie = `${ACTING_TENANT_COOKIE}=${encodeURIComponent(tenantId)}; path=/; max-age=86400; samesite=lax`;
}

function clearActingTenantCookie(): void {
  document.cookie = `${ACTING_TENANT_COOKIE}=; path=/; max-age=0; samesite=lax`;
}

function TenantSwitcher({ homeTenantId, collapsed }: { homeTenantId: string; collapsed: boolean }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [acting, setActing] = useState<string | null>(null);

  // Read the cookie on mount (client-only — avoids hydration mismatch).
  useEffect(() => { setActing(readActingTenantCookie()); }, []);

  const { data, isLoading } = useQuery({
    queryKey: ["platform-tenants"],
    queryFn: () => api.tenant.platform.tenants(),
    enabled: open,
    staleTime: 60_000,
  });

  const tenants = useMemo(() => data?.tenants ?? [], [data]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return tenants;
    return tenants.filter(
      (t) => t.name.toLowerCase().includes(q) || t.tenant_id.toLowerCase().includes(q),
    );
  }, [tenants, search]);

  const selectTenant = useCallback((tenantId: string) => {
    if (tenantId === homeTenantId) {
      clearActingTenantCookie();
    } else {
      setActingTenantCookie(tenantId);
    }
    // Reload so every subsequent request re-signs the HMAC with the new tenant
    // and React Query refetches against the acting tenant's scope.
    window.location.reload();
  }, [homeTenantId]);

  const isActingElsewhere = acting != null && acting !== homeTenantId;
  const label = isActingElsewhere ? "Switch tenant" : "Tenant context";

  return (
    <div className={cn("shrink-0 pt-2", collapsed ? "px-0" : "px-2")} data-testid="tenant-switcher">
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={collapsed ? label : undefined}
        className={cn(
          "flex items-center rounded-md text-meta transition-colors duration-150 cursor-pointer text-left",
          collapsed ? "size-9 justify-center mx-auto" : "h-8 w-full gap-2 px-2.5",
          isActingElsewhere
            ? "bg-primary/10 text-primary hover:bg-primary/15"
            : "text-fg-secondary hover:bg-sidebar-accent hover:text-foreground",
        )}
        title="Switch tenant context"
      >
        <ArrowLeftRight className="size-3.5 shrink-0" strokeWidth={1.75} />
        {!collapsed && <span className="truncate">{label}</span>}
      </button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-md p-0 overflow-hidden">
          <DialogHeader className="px-4 pt-4 pb-2">
            <DialogTitle className="text-subhead">Switch tenant context</DialogTitle>
            <DialogDescription className="text-meta">
              Operate the console inside another tenant. Actions are authorized by
              your platform role and audited under the selected tenant.
            </DialogDescription>
          </DialogHeader>

          <div className="px-4 pb-2">
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 size-[14px] text-muted-foreground" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search tenants by name or ID…"
                data-testid="tenant-switcher-search"
                className="w-full pl-8 pr-3 py-2 text-body rounded-md border border-input bg-background outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </div>
          </div>

          <div className="max-h-[320px] overflow-y-auto px-2 pb-3">
            {isLoading && (
              <div className="flex items-center justify-center py-8 text-muted-foreground">
                <Loader2 className="size-4 animate-spin" />
              </div>
            )}
            {!isLoading && filtered.length === 0 && (
              <p className="px-3 py-6 text-center text-meta text-muted-foreground">
                No tenants match.
              </p>
            )}
            {!isLoading && filtered.map((t) => {
              const isHome = t.tenant_id === homeTenantId;
              const isActive = acting != null ? t.tenant_id === acting : isHome;
              return (
                <button
                  key={t.tenant_id}
                  type="button"
                  onClick={() => selectTenant(t.tenant_id)}
                  data-testid={`tenant-switcher-option-${t.tenant_id}`}
                  className={cn(
                    "w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-left transition-colors duration-150",
                    isActive ? "bg-accent" : "hover:bg-accent/60",
                  )}
                >
                  <Building2 className="size-[15px] shrink-0 text-muted-foreground" strokeWidth={1.75} />
                  <div className="flex-1 min-w-0">
                    <p className="text-body truncate">
                      {t.name}
                      {isHome && (
                        <span className="ml-1.5 text-eyebrow text-muted-foreground">
                          Home
                        </span>
                      )}
                    </p>
                    <p className="text-eyebrow font-mono text-muted-foreground truncate">{t.tenant_id}</p>
                  </div>
                  {isActive && <Check className="size-[15px] shrink-0 text-primary" strokeWidth={2} />}
                </button>
              );
            })}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ── G2: persistent "Acting in: <tenant>" banner ──────────────────────────────
function ActingTenantBanner({ homeTenantId }: { homeTenantId: string }) {
  const [acting, setActing] = useState<string | null>(null);
  useEffect(() => { setActing(readActingTenantCookie()); }, []);

  const { data } = useQuery({
    queryKey: ["platform-tenants"],
    queryFn: () => api.tenant.platform.tenants(),
    enabled: acting != null && acting !== homeTenantId,
    staleTime: 60_000,
  });

  if (acting == null || acting === homeTenantId) return null;

  const name = data?.tenants.find((t) => t.tenant_id === acting)?.name ?? acting;

  const returnHome = () => {
    clearActingTenantCookie();
    window.location.reload();
  };

  return (
    <div
      data-testid="acting-tenant-banner"
      className="flex items-center gap-2 px-4 py-1.5 bg-status-warn-bg text-status-warn-fg border-b border-status-warn-border text-meta"
    >
      <ShieldAlert className="size-[14px] shrink-0" strokeWidth={1.75} />
      <span className="truncate">
        Acting in tenant: <span className="font-medium">{name}</span>
      </span>
      <button
        type="button"
        onClick={returnHome}
        data-testid="acting-tenant-return-home"
        className="ml-auto inline-flex items-center gap-1 px-2 py-0.5 rounded-md hover:bg-status-warn-bg/60 transition-colors duration-150"
      >
        <X className="size-[12px]" strokeWidth={2} />
        Return to home tenant
      </button>
    </div>
  );
}

// ── Main shell ───────────────────────────────────────────────────────────────
export function LupiShell({ children }: { children: React.ReactNode }) {
  const { mode, toggleMode, mobileOpen, setMobileOpen } = useLupiShell();
  const collapsed = mode === "collapsed";
  const pathname = usePathname() || "/";
  const { user, isSuperAdmin } = useAuth();
  // M7 / ENT-2a: slide the server-side idle clock on real interaction.
  useSessionIdle();

  // ⌘B / Ctrl+B toggles expanded ⇄ collapsed. The sidebar never hides.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "b") {
        e.preventDefault();
        toggleMode();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [toggleMode]);

  // Close the mobile drawer on navigation.
  useEffect(() => { setMobileOpen(false); }, [pathname, setMobileOpen]);

  const closeMobile = useCallback(() => setMobileOpen(false), [setMobileOpen]);

  return (
    <div className="flex h-[100dvh] w-full">
      {/* Always-mounted marker — visible to e2e regardless of mode */}
      <span data-testid="lupi-shell" data-mode={mode} className="sr-only" aria-hidden />

      {/* Sidebar (≥768px): expanded 240px or collapsed 56px, never hidden. */}
      <aside
        data-testid="app-sidebar"
        data-mode={mode}
        aria-label="Primary"
        className="hidden h-full shrink-0 flex-col border-r border-sidebar-border bg-sidebar md:flex"
        style={{
          width: collapsed ? SIDEBAR_COLLAPSED_W : SIDEBAR_EXPANDED_W,
          transition: "width 200ms var(--lupi-ease, ease-out)",
        }}
      >
        <SidebarContent collapsed={collapsed} />
      </aside>

      {/* Drawer (<768px): the same content, opened from the top bar's hamburger. */}
      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent side="left" className="w-[280px] gap-0 bg-sidebar p-0" data-testid="app-sidebar-sheet">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <SidebarContent collapsed={false} onNavigate={closeMobile} />
        </SheetContent>
      </Sheet>

      {/* Content column. A definite viewport height (not min-h-screen) so
          full-height consoles (audit, alerts) can fill it; overflow-y-auto
          keeps scrolling inside the shell. */}
      <main
        id="main-content"
        className="relative flex h-[100dvh] min-w-0 flex-1 flex-col overflow-y-auto"
      >
        {/* G2: persistent acting-tenant banner — only renders for a platform
            operator who has switched into a non-home tenant. */}
        {isSuperAdmin && user && <ActingTenantBanner homeTenantId={user.tenant_id} />}
        {children}
      </main>
    </div>
  );
}
