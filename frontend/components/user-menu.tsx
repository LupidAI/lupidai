"use client";

import { useCallback, useState, useSyncExternalStore } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useQueryClient } from "@tanstack/react-query";
import { useTheme } from "next-themes";
import {
  Accessibility,
  Fingerprint,
  Keyboard,
  Laptop,
  LogOut,
  Loader2,
  Moon,
  Sun,
  User as UserIcon,
} from "lucide-react";

import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";
import { useAuth } from "@/hooks/use-auth";
import { useComfortMode } from "@/hooks/use-comfort-mode";
import { humanizeRole } from "@/lib/humanize";
import { cn } from "@/lib/utils";

const SECURITY_KEYS_HREF = "/tenant/settings/security-keys";

type ThemeChoice = "light" | "dark" | "system";

const THEME_OPTIONS: { value: ThemeChoice; label: string; icon: typeof Sun }[] = [
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
  { value: "system", label: "System", icon: Laptop },
];

const noopSubscribe = () => () => {};

const ROW_CLASS =
  "flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-body text-foreground transition-colors duration-150 hover:bg-accent focus-visible:outline-none focus-visible:bg-accent";

/**
 * UserMenu — the account menu in the unified top bar (`AppTopBar`, UX-33).
 *
 * One home for everything about the signed-in operator: name, email and a
 * humanised role, then appearance (theme + comfort mode — moved here from the
 * old rail footer), security keys, the keyboard-shortcut legend, and sign out.
 *
 * It is NEVER inside an `aria-hidden` ancestor (the rail flyout is `inert`
 * while collapsed), so Sign out stays reachable in every nav mode (L-2).
 */
export function UserMenu() {
  const { user } = useAuth();
  const router = useRouter();
  const pathname = usePathname();
  const qc = useQueryClient();
  const { theme, setTheme } = useTheme();
  const { enabled: comfortEnabled, toggle: toggleComfort } = useComfortMode();
  const [loggingOut, setLoggingOut] = useState(false);
  // Controlled: the menu lives in the persistent dashboard layout, so an
  // uncontrolled popover would survive client-side navigation and sit on top
  // of the new page. State is "the pathname the menu was opened on"; rows
  // close it explicitly. On a route change we reset that state DURING RENDER
  // (React's "adjust state when a prop changes" pattern — no effect, so no
  // set-state-in-effect lint). Merely deriving `open` from it is not enough:
  // a stale `openedAt` would make the menu reopen on its own after A→B→A
  // (browser back).
  const [openedAt, setOpenedAt] = useState<string | null>(null);
  if (openedAt !== null && openedAt !== pathname) {
    setOpenedAt(null);
  }
  const open = openedAt !== null && openedAt === pathname;
  const setOpen = useCallback(
    (next: boolean) => setOpenedAt(next ? pathname : null),
    [pathname],
  );
  // next-themes only knows the stored theme after mount; avoid a
  // server/client mismatch on the "checked" radio.
  const mounted = useSyncExternalStore(noopSubscribe, () => true, () => false);

  const handleLogout = useCallback(async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await fetch("/api/auth/logout", { method: "POST" });
      await qc.invalidateQueries({ queryKey: ["dashboard-auth"] });
      router.push("/login");
      router.refresh();
    } catch {
      router.push("/login");
    } finally {
      setLoggingOut(false);
    }
  }, [loggingOut, qc, router]);

  const openShortcuts = useCallback(() => {
    // Close first so Esc in the legend dismisses the legend, not this menu.
    setOpen(false);
    window.dispatchEvent(new Event("open-shortcut-legend"));
  }, [setOpen]);

  if (!user) return null;

  const activeTheme: ThemeChoice =
    mounted && (theme === "light" || theme === "dark" || theme === "system")
      ? theme
      : "system";

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        data-testid="user-menu-trigger"
        aria-label={`Account menu — ${user.full_name}`}
        className={cn(
          "flex size-8 shrink-0 items-center justify-center rounded-md",
          "text-fg-tertiary transition-colors duration-150",
          "hover:bg-accent hover:text-foreground",
          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
        )}
      >
        <UserIcon className="size-[18px]" strokeWidth={1.75} />
      </PopoverTrigger>

      <PopoverContent
        data-testid="user-menu-dropdown"
        align="end"
        sideOffset={6}
        className="w-64 gap-0 p-0"
      >
        {/* Identity */}
        <div className="flex items-center gap-2.5 px-3.5 py-3">
          <div
            className="flex size-7 shrink-0 items-center justify-center rounded-full bg-primary/15 text-meta font-bold text-primary"
            aria-hidden
          >
            {user.full_name.charAt(0).toUpperCase()}
          </div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-body font-medium text-foreground">
              {user.full_name}
            </p>
            <p className="truncate text-meta text-muted-foreground">
              {user.email}
            </p>
            <p
              className="mt-0.5 truncate text-meta text-fg-tertiary"
              data-testid="user-menu-role"
            >
              {humanizeRole(user.role)}
            </p>
          </div>
        </div>

        <div className="h-px bg-foreground/[0.08]" />

        {/* Appearance */}
        <div className="px-3.5 pb-1 pt-2.5">
          <p className="text-eyebrow font-semibold uppercase tracking-[0.04em] text-fg-tertiary">
            Appearance
          </p>
        </div>
        <div
          role="radiogroup"
          aria-label="Theme"
          data-testid="user-menu-theme"
          className="mx-3.5 mb-2 grid grid-cols-3 gap-1 rounded-md bg-muted p-0.5"
        >
          {THEME_OPTIONS.map(({ value, label, icon: Icon }) => {
            const checked = activeTheme === value;
            return (
              <button
                key={value}
                type="button"
                role="radio"
                aria-checked={checked}
                data-testid={`user-menu-theme-${value}`}
                onClick={() => setTheme(value)}
                className={cn(
                  "flex items-center justify-center gap-1 rounded px-1.5 py-1 text-meta transition-colors duration-150",
                  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  checked
                    ? "bg-background text-foreground shadow-sm"
                    : "text-fg-tertiary hover:text-foreground",
                )}
              >
                <Icon className="size-3.5" aria-hidden />
                {label}
              </button>
            );
          })}
        </div>
        {/* The <label> text names the switch — no aria-label, or the
            accessible name doubles up as "Comfort mode Comfort mode". */}
        <label className={cn(ROW_CLASS, "cursor-pointer justify-between")}>
          <span className="flex items-center gap-2.5">
            <Accessibility className="size-4 text-fg-tertiary" aria-hidden />
            Comfort mode
          </span>
          <Switch
            size="sm"
            checked={comfortEnabled}
            onCheckedChange={() => toggleComfort()}
            data-testid="user-menu-comfort-toggle"
          />
        </label>

        <div className="h-px bg-foreground/[0.08]" />

        {/* Account */}
        <Link
          href={SECURITY_KEYS_HREF}
          data-testid="user-menu-security-keys"
          className={ROW_CLASS}
          onClick={() => setOpen(false)}
        >
          <Fingerprint className="size-4 text-fg-tertiary" aria-hidden />
          Security keys
        </Link>
        <button
          type="button"
          onClick={openShortcuts}
          data-testid="user-menu-shortcuts"
          className={cn(ROW_CLASS, "justify-between")}
        >
          <span className="flex items-center gap-2.5">
            <Keyboard className="size-4 text-fg-tertiary" aria-hidden />
            Keyboard shortcuts
          </span>
          <kbd className="rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-eyebrow text-fg-tertiary">
            ?
          </kbd>
        </button>

        <div className="h-px bg-foreground/[0.08]" />

        <button
          type="button"
          onClick={handleLogout}
          disabled={loggingOut}
          data-testid="user-menu-sign-out"
          className={cn(ROW_CLASS, "py-2.5 disabled:opacity-60")}
        >
          {loggingOut ? (
            <Loader2 className="size-4 animate-spin" aria-hidden />
          ) : (
            <LogOut className="size-4" aria-hidden />
          )}
          Sign out
        </button>
      </PopoverContent>
    </Popover>
  );
}
