"use client";

import { createContext, useCallback, useContext, useEffect, useState } from "react";

/**
 * Sidebar mode (UX_OVERHAUL_PLAN §3a, W2-T2).
 *
 * - `expanded`  — 240px, icon + label, section headers.
 * - `collapsed` — 56px icon rail with tooltips. Never hidden (Principle 5).
 *
 * The pre-W2 values `docked` / `floating` are migrated on read: `docked` →
 * `expanded`, `floating` → `collapsed` (the hover-to-reveal blister is gone).
 * With nothing stored, the first visit is expanded at ≥1280px and collapsed
 * below. ⌘B toggles between the two (wired in `LupiShell`).
 *
 * Below 768px the sidebar renders in a Sheet; `mobileOpen` drives it and
 * the top bar's hamburger toggles it.
 */
export type LupiShellMode = "expanded" | "collapsed";

export const SIDEBAR_MODE_STORAGE_KEY = "lupi.sidebar.mode";

/** Viewport width (px) at and above which the first visit starts expanded. */
export const SIDEBAR_EXPANDED_MIN_WIDTH = 1280;

/** Translate a stored value (current or legacy) into a mode, or `null`. */
export function parseStoredMode(stored: string | null | undefined): LupiShellMode | null {
  switch (stored) {
    case "expanded":
    case "docked":
      return "expanded";
    case "collapsed":
    case "floating":
      return "collapsed";
    default:
      return null;
  }
}

/** The mode a first visit (nothing stored) starts in for a viewport width. */
export function defaultModeForWidth(width: number): LupiShellMode {
  return width >= SIDEBAR_EXPANDED_MIN_WIDTH ? "expanded" : "collapsed";
}

type Ctx = {
  mode: LupiShellMode;
  setMode: (m: LupiShellMode) => void;
  toggleMode: () => void;
  mobileOpen: boolean;
  setMobileOpen: (open: boolean) => void;
};

const LupiShellCtx = createContext<Ctx | null>(null);

function persist(mode: LupiShellMode): void {
  try { localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, mode); } catch {}
}

export function LupiShellProvider({ children }: { children: React.ReactNode }) {
  // SSR renders expanded; the effect below reconciles with storage/viewport
  // before the first paint the user can interact with.
  const [mode, setModeState] = useState<LupiShellMode>("expanded");
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    let stored: string | null = null;
    try { stored = localStorage.getItem(SIDEBAR_MODE_STORAGE_KEY); } catch {}
    const migrated = parseStoredMode(stored);
    if (migrated) {
      setModeState(migrated);
      // Rewrite legacy values so the next read is a plain mode.
      if (stored !== migrated) persist(migrated);
      return;
    }
    setModeState(defaultModeForWidth(window.innerWidth));
  }, []);

  const setMode = useCallback((m: LupiShellMode) => {
    setModeState(m);
    persist(m);
  }, []);

  const toggleMode = useCallback(() => {
    setModeState(prev => {
      const next: LupiShellMode = prev === "expanded" ? "collapsed" : "expanded";
      persist(next);
      return next;
    });
  }, []);

  return (
    <LupiShellCtx.Provider value={{ mode, setMode, toggleMode, mobileOpen, setMobileOpen }}>
      {children}
    </LupiShellCtx.Provider>
  );
}

export function useLupiShell(): Ctx {
  const ctx = useContext(LupiShellCtx);
  if (!ctx) throw new Error("useLupiShell must be used within LupiShellProvider");
  return ctx;
}
