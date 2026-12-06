"use client";
import type { Chip, Horizon, ObservabilityState } from "./use-observability-state";

const HORIZON_OPTIONS: Horizon[] = ["1h", "24h", "7d", "30d"];

interface Props {
  state: ObservabilityState;
  onRemove: (chip: Chip) => void;
  onChangeSince: (since: Horizon) => void;
}

export function FilterChipStrip({ state, onRemove, onChangeSince }: Props) {
  return (
    <div className="flex flex-wrap items-center gap-2 px-4 py-2 border-b border-border bg-muted/30">
      <select
        data-testid="chip-since"
        className="rounded-md bg-muted px-2 py-1 text-sm"
        value={state.since}
        onChange={(e) => onChangeSince(e.target.value as Horizon)}
      >
        {HORIZON_OPTIONS.map((h) => (
          <option key={h} value={h}>
            {h}
          </option>
        ))}
      </select>
      {state.project && (
        <ChipPill
          testId={`chip-project-${state.project}`}
          label={`project: ${state.project}`}
          onRemove={() => onRemove({ type: "project", value: state.project! })}
        />
      )}
      {state.fleet.map((f) => (
        <ChipPill
          key={f}
          testId={`chip-fleet-${f}`}
          label={`📦 ${f}`}
          onRemove={() => onRemove({ type: "fleet", value: f })}
        />
      ))}
      {state.endpoint.map((e) => (
        <ChipPill
          key={e}
          testId={`chip-endpoint-${e}`}
          label={e}
          onRemove={() => onRemove({ type: "endpoint", value: e })}
        />
      ))}
      {state.kind.map((k) => (
        <ChipPill
          key={k}
          testId={`chip-kind-${k}`}
          label={k}
          tone={k}
          onRemove={() => onRemove({ type: "kind", value: k })}
        />
      ))}
    </div>
  );
}

function ChipPill({
  testId,
  label,
  onRemove,
  tone,
}: {
  testId: string;
  label: string;
  onRemove: () => void;
  tone?: string;
}) {
  const toneClass =
    tone === "deny"
      ? "bg-red-500/15 text-red-300"
      : tone === "anom"
        ? "bg-yellow-500/15 text-yellow-300"
        : tone === "hitl"
          ? "bg-blue-500/15 text-blue-300"
          : "bg-muted text-foreground";
  return (
    <span
      data-testid={testId}
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs ${toneClass}`}
    >
      {label}
      <button
        data-testid={`${testId}-remove`}
        className="hover:opacity-100 opacity-70"
        onClick={onRemove}
        aria-label={`Remove ${label}`}
      >
        ✕
      </button>
    </span>
  );
}
