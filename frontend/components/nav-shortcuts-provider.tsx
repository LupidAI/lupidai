"use client";

import { useNavShortcuts } from "@/hooks/use-nav-shortcuts";

// Thin client wrapper — mounts the G+key chord hook at layout level.
export function NavShortcutsProvider({ children }: { children?: React.ReactNode }) {
  useNavShortcuts();
  return <>{children}</>;
}
