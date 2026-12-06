"use client";

import type { ViewMode } from "../_hooks/useAlertsUrlState";

const MODES: ReadonlyArray<{ id: ViewMode; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "triage", label: "Triage" },
  { id: "all", label: "All firings" },
];

export function ViewModeToggle({
  value,
  onChange,
}: {
  value: ViewMode;
  onChange: (v: ViewMode) => void;
}) {
  return (
    <div
      className="inline-flex items-center rounded-md border bg-background p-0.5"
      role="tablist"
      data-testid="alerts-view-mode-toggle"
    >
      {MODES.map((m) => {
        const active = m.id === value;
        return (
          <button
            key={m.id}
            type="button"
            role="tab"
            aria-selected={active}
            data-testid={`alerts-view-${m.id}`}
            onClick={() => onChange(m.id)}
            className={
              "px-3 py-1.5 text-sm font-medium rounded-sm transition-colors " +
              (active
                ? "bg-accent text-accent-foreground"
                : "text-muted-foreground hover:text-foreground")
            }
          >
            {m.label}
          </button>
        );
      })}
    </div>
  );
}
