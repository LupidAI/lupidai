"use client";

import { useCallback, useMemo, useSyncExternalStore } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Menu, Search, ShieldQuestion } from "lucide-react";

import { useLupiShell } from "@/components/lupi-shell-context";
import { NotificationBell, usePendingApprovals } from "@/components/notification-bell";
import { UserMenu } from "@/components/user-menu";
import { WorkspaceSwitcher } from "@/components/workspace-switcher";
import { scopeIdsFromPath } from "@/hooks/use-active-scope";
import { cn } from "@/lib/utils";

const noopSubscribe = () => () => {};
const readIsMac = () => /Mac|iPhone|iPad/.test(navigator.userAgent);

function openPalette(): void {
  // Reuse the palette's existing open mechanism (its global ⌘K listener).
  window.dispatchEvent(
    new KeyboardEvent("keydown", { key: "k", metaKey: true, bubbles: true }),
  );
}

/**
 * AppTopBar — the one sticky top bar on every dashboard route (UX-24/31/33).
 *
 * Rendered inside the LupiShell content column (above the onboarding banner)
 * so it owns the full row: nothing can sit underneath the bell / account
 * controls any more. Left: hamburger (<768px) + the crumb chain
 * (`WorkspaceSwitcher`). Right: Search (⌘K), the amber approvals pill,
 * the notification bell and the account menu.
 */
export function AppTopBar() {
  const pathname = usePathname() || "/";
  const { workspaceId } = useMemo(() => scopeIdsFromPath(pathname), [pathname]);
  const { mobileOpen, setMobileOpen } = useLupiShell();

  const isMac = useSyncExternalStore(noopSubscribe, readIsMac, () => false);

  const toggleMobileNav = useCallback(
    () => setMobileOpen(!mobileOpen),
    [mobileOpen, setMobileOpen],
  );

  const { count: approvalsCount } = usePendingApprovals(workspaceId);
  const approvalsHref = workspaceId
    ? `/workspaces/${workspaceId}/approvals`
    : null;

  return (
    <header
      data-testid="app-top-bar"
      className={cn(
        "sticky top-0 z-40 flex h-12 shrink-0 items-center gap-2 border-b border-border",
        "bg-background/95 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/80 md:px-4",
      )}
    >
      {/* Left: hamburger (mobile only) + crumbs */}
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <button
          type="button"
          onClick={toggleMobileNav}
          aria-label="Open navigation"
          aria-expanded={mobileOpen}
          data-testid="app-top-bar-menu"
          className={cn(
            "flex size-8 shrink-0 items-center justify-center rounded-md md:hidden",
            "text-fg-tertiary transition-colors duration-150 hover:bg-accent hover:text-foreground",
            "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          )}
        >
          <Menu className="size-[18px]" strokeWidth={1.75} />
        </button>
        <div className="min-w-0 flex-1" data-testid="app-top-bar-crumbs">
          <WorkspaceSwitcher />
        </div>
      </div>

      {/* Right: search, approvals pill, bell, account */}
      <div className="flex shrink-0 items-center gap-1">
        <button
          type="button"
          onClick={openPalette}
          aria-label="Search (⌘K)"
          data-testid="app-top-bar-search"
          className={cn(
            "flex h-8 items-center gap-1.5 rounded-md border border-border px-2 text-body",
            "text-fg-tertiary transition-colors duration-150 hover:bg-accent hover:text-foreground",
            "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          )}
        >
          <Search className="size-3.5" aria-hidden />
          <span className="hidden sm:inline">Search</span>
          <kbd
            className="hidden rounded border border-border bg-muted/40 px-1 font-mono text-eyebrow leading-4 text-fg-tertiary sm:inline"
            suppressHydrationWarning
          >
            {isMac ? "⌘K" : "Ctrl+K"}
          </kbd>
        </button>

        {approvalsHref && approvalsCount > 0 && (
          <Link
            href={approvalsHref}
            data-testid="app-top-bar-approvals"
            aria-label={`${approvalsCount} approval${approvalsCount === 1 ? "" : "s"} waiting`}
            className={cn(
              "flex h-8 items-center gap-1.5 rounded-full px-2.5 text-meta font-medium",
              "bg-status-warn-bg text-status-warn-fg ring-1 ring-inset ring-status-warn-border",
              "transition-colors duration-150 hover:brightness-95",
              "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
            )}
          >
            <ShieldQuestion className="size-3.5" aria-hidden />
            <span className="tabular-nums">
              {approvalsCount} {approvalsCount === 1 ? "approval" : "approvals"}
            </span>
          </Link>
        )}

        <NotificationBell />
        <UserMenu />
      </div>
    </header>
  );
}
