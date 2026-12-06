"use client";
import { useState, useEffect, useMemo } from "react";
import { X } from "lucide-react";

import { useFocusTrap } from "@/hooks/use-focus-trap";
import { chordLegend, useScopeNav } from "@/hooks/use-nav-shortcuts";

// The "Go to" rows come from `chordLegend()` over the current scope's resolved
// nav (the same chain the G-chords resolve against), so the legend lists only
// the chords that do something on this page, with the label of the page they
// open here ("Devices" on an endpoint project, "Agent" on an agent project).
const GLOBAL_SHORTCUTS: { key: string; label: string }[] = [
  { key: "⌘K", label: "Command palette" },
  { key: "?", label: "Keyboard shortcuts" },
  { key: "Esc", label: "Close dialog or palette" },
];

export function ShortcutLegend() {
  const [open, setOpen] = useState(false);
  const { chain } = useScopeNav();
  const chords = useMemo(() => chordLegend(chain), [chain]);
  // Modal focus contract: focus moves to the first control (Close) on open,
  // Tab stays inside the panel, and focus returns to the trigger on close.
  const panelRef = useFocusTrap<HTMLDivElement>(open, { focusFirstOnOpen: true });

  useEffect(() => {
    // `open-shortcut-legend` (palette, account menu) opens the legend;
    // `toggle-shortcut-legend` (the `?` key) opens it or, pressed again, closes it.
    const onOpen = () => setOpen(true);
    const onToggle = () => setOpen((o) => !o);
    window.addEventListener("open-shortcut-legend", onOpen);
    window.addEventListener("toggle-shortcut-legend", onToggle);
    return () => {
      window.removeEventListener("open-shortcut-legend", onOpen);
      window.removeEventListener("toggle-shortcut-legend", onToggle);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  if (!open) return null;

  const sections: { title: string; rows: { key: string; label: string; testId?: string }[] }[] = [
    { title: "Global", rows: GLOBAL_SHORTCUTS },
    {
      title: "Go to",
      rows: chords.map((c) => ({ key: c.key, label: c.label, testId: `shortcut-chord-${c.letter}` })),
    },
  ];

  return (
    <div
      className="fixed inset-0 z-[300] flex items-center justify-center"
      onClick={() => setOpen(false)}
    >
      {/* Backdrop */}
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" />

      {/* Panel */}
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Keyboard shortcuts"
        className="relative z-10 mx-4 w-full max-w-sm overflow-hidden rounded-xl border border-border bg-popover text-popover-foreground shadow-2xl animate-in fade-in-0 zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
        data-testid="shortcut-legend"
      >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <span className="text-subhead font-semibold text-foreground">Keyboard shortcuts</span>
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="flex size-6 items-center justify-center rounded text-fg-tertiary transition-colors hover:bg-accent hover:text-foreground"
            aria-label="Close"
          >
            <X className="size-3.5" />
          </button>
        </div>

        {/* Shortcuts list */}
        <div className="space-y-4 px-4 py-3">
          {sections.map((section) => (
            <div key={section.title}>
              <p className="mb-2 text-meta font-medium text-fg-tertiary">{section.title}</p>
              {section.rows.length === 0 ? (
                <p className="text-meta text-fg-tertiary" data-testid="shortcut-legend-no-chords">
                  Open a workspace or project to use G shortcuts.
                </p>
              ) : (
                <div className="space-y-1">
                  {section.rows.map(({ key, label, testId }) => (
                    <div key={key} className="flex items-center justify-between gap-4" data-testid={testId}>
                      <span className="text-body text-fg-secondary">{label}</span>
                      <kbd className="inline-flex shrink-0 items-center gap-[3px] rounded border border-border bg-surface-2 px-[6px] py-[2px] font-mono text-meta leading-none text-fg-secondary">
                        {key}
                      </kbd>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Footer hint */}
        <div className="border-t border-border px-4 py-2 text-center">
          <span className="text-meta text-fg-tertiary">
            Press <kbd className="font-mono text-fg-secondary">?</kbd> or{" "}
            <kbd className="font-mono text-fg-secondary">Esc</kbd> to close
          </span>
        </div>
      </div>
    </div>
  );
}
