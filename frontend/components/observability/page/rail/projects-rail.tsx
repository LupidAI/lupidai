"use client";
/**
 * ProjectsRail — Task 1.9.
 *
 * Workspace-scope master rail: vertical list of projects in the current
 * workspace. Each row carries a severity dot (coloured by `severity_band`),
 * the project name, and a right-aligned metadata line of the shape
 * "<device_count> · <N alerts | ok>". Clicking a row emits `onSelect(id)`;
 * when `selectedId === project.id` the row button gets `bg-muted` to mark
 * the active project.
 *
 * Dot colour mapping (see `dotColor` below):
 *   - critical | high             → red
 *   - medium  | low | anom        → yellow
 *   - everything else (incl. ok)  → green
 *
 * Tailwind utility colours are used directly here — `EV-FE-VISUAL-TOKENS`
 * forbids raw hex literals, not utility classes.
 */

// ─── Types ────────────────────────────────────────────────────────────────────

export interface ProjectRow {
  id: string;
  name: string;
  device_count: number;
  open_firing_count: number;
  severity_band: string;
}

interface Props {
  projects: ProjectRow[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}

// ─── Component ────────────────────────────────────────────────────────────────

export function ProjectsRail({ projects, selectedId, onSelect }: Props) {
  return (
    <div className="flex flex-col gap-1 p-2 text-xs">
      {projects.map((p) => {
        const selected = selectedId === p.id;
        const meta =
          p.open_firing_count > 0
            ? `${p.open_firing_count} alerts`
            : "ok";
        const rowClass = [
          "flex w-full items-center gap-2 px-2 py-1 rounded text-left hover:bg-accent",
          selected ? "bg-muted" : "",
        ]
          .filter(Boolean)
          .join(" ");
        return (
          <button
            key={p.id}
            type="button"
            className={rowClass}
            onClick={() => onSelect(p.id)}
            data-testid={`project-row-${p.id}`}
          >
            <span
              className={`inline-block h-2 w-2 rounded-full ${dotColor(p.severity_band)}`}
              data-testid={`project-row-${p.id}-dot`}
            />
            <span className="flex-1 truncate">{p.name}</span>
            <span className="text-muted-foreground tabular-nums">
              {p.device_count} · {meta}
            </span>
          </button>
        );
      })}
    </div>
  );
}

// ─── Dot colour ───────────────────────────────────────────────────────────────

function dotColor(sev: string): string {
  if (sev === "critical" || sev === "high") return "bg-red-500";
  if (sev === "medium" || sev === "low" || sev === "anom")
    return "bg-yellow-500";
  return "bg-green-500";
}
