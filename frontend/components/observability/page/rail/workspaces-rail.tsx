"use client";
/**
 * WorkspacesRail — Task 3.2 (full implementation).
 *
 * Left rail at tenant scope on the Observability page. Lists workspaces
 * ranked worst-band-first (critical → high → medium → ok) and links each row
 * to that workspace's observability page.
 *
 * Naming note: the plan reference snippet calls the prop `children`, which
 * collides with React's implicit JSX-children prop. We use `items` here and
 * at the call site to keep ESLint quiet and the contract explicit.
 *
 * Backend key reminder: `critical_count` is the real key emitted by
 * `crates/agentum-api/src/routes/observability_risk.rs::counts_to_breakdown`.
 */
import Link from "next/link";
import type { RiskBand, RiskChildRow } from "@/lib/types";

const BORDER: Record<RiskBand, string> = {
  critical: "border-l-4 border-red-600 bg-red-500/10",
  high: "border-l-4 border-orange-500 bg-orange-500/10",
  medium: "border-l-4 border-amber-400 bg-amber-500/10",
  ok: "border-l-4 border-emerald-500 bg-emerald-500/10",
};

const ORDER: Record<RiskBand, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  ok: 3,
};

function summary(c: RiskChildRow): string {
  const crit = c.breakdown.alerts.counts.critical_count ?? 0;
  return `${c.band} · ${crit} crit firings`;
}

export function WorkspacesRail({ items }: { items: RiskChildRow[] }) {
  const sorted = [...items].sort((a, b) => ORDER[a.band] - ORDER[b.band]);
  return (
    <div
      data-testid="workspaces-rail"
      className="rounded-md border bg-card p-3"
    >
      <div className="mb-2 text-xs font-semibold text-muted-foreground">
        WORKSPACES ({items.length}) — by risk
      </div>
      {sorted.map((c) => (
        <Link
          key={c.id}
          href={`/workspaces/${c.id}`}
          data-testid={`workspace-rail-row-${c.id}`}
          className={`mb-1 block rounded-sm p-2 ${BORDER[c.band]}`}
        >
          <div className="text-sm font-medium">{c.name}</div>
          <div className="text-xs text-muted-foreground">{summary(c)}</div>
        </Link>
      ))}
    </div>
  );
}
