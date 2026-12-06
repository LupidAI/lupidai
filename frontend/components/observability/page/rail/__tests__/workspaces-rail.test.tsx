/**
 * WorkspacesRail — Task 3.2 tests.
 *
 * Covers the LEFT RAIL component used at tenant scope on the Observability
 * page. The rail lists workspaces ranked worst-band-first and links each row
 * to the per-workspace observability page.
 *
 * Asserts:
 *   1. Each `RiskChildRow` renders with testid `workspace-rail-row-${id}`.
 *   2. Rows are sorted worst-band-first (critical before medium) regardless
 *      of input order.
 *   3. Critical rows pick up the red left-border accent class.
 *   4. Every row is wrapped in a Next.js `<Link>` pointing at
 *      `/workspaces/${id}`.
 *   5. The row summary text includes "<N> crit firings" sourced from
 *      `breakdown.alerts.counts.critical_count`.
 *
 * Backend key reminder: `critical_count` is the real key emitted by
 * `crates/agentum-api/src/routes/observability_risk.rs::counts_to_breakdown`.
 */
import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { WorkspacesRail } from "@/components/observability/page/rail/workspaces-rail";
import type { RiskChildRow } from "@/lib/types";

const items: RiskChildRow[] = [
  // NOTE: medium first in input — sort must move ws-prod ahead of ws-dev.
  {
    id: "ws-dev",
    name: "dev",
    kind: "workspace",
    band: "medium",
    breakdown: {
      shield: { band: "ok", counts: {} },
      alerts: { band: "medium", counts: { critical_count: 0, high_count: 0 } },
      anomaly: { band: "ok", counts: {} },
      hitl: { band: "ok", counts: {} },
    },
    band_changed_at: null,
  },
  {
    id: "ws-prod",
    name: "prod-alpha",
    kind: "workspace",
    band: "critical",
    breakdown: {
      shield: { band: "ok", counts: {} },
      alerts: {
        band: "critical",
        counts: { critical_count: 3, high_count: 1 },
      },
      anomaly: { band: "ok", counts: {} },
      hitl: { band: "ok", counts: {} },
    },
    band_changed_at: null,
  },
];

describe("WorkspacesRail", () => {
  it("renders one row per workspace with stable testids", () => {
    render(<WorkspacesRail items={items} />);
    expect(screen.getByTestId("workspace-rail-row-ws-prod")).toBeInTheDocument();
    expect(screen.getByTestId("workspace-rail-row-ws-dev")).toBeInTheDocument();
  });

  it("orders rows worst-band-first (critical before medium)", () => {
    render(<WorkspacesRail items={items} />);
    const rows = screen.getAllByTestId(/workspace-rail-row-/);
    expect(rows.map((r) => r.getAttribute("data-testid"))).toEqual([
      "workspace-rail-row-ws-prod",
      "workspace-rail-row-ws-dev",
    ]);
  });

  it("applies the red left-border accent class to the critical row", () => {
    render(<WorkspacesRail items={items} />);
    const critical = screen.getByTestId("workspace-rail-row-ws-prod");
    expect(critical.className).toMatch(/border-red-/);
  });

  it("wraps each row in a Next.js Link pointing at /workspaces/${id}", () => {
    render(<WorkspacesRail items={items} />);
    const prodRow = screen.getByTestId("workspace-rail-row-ws-prod");
    const devRow = screen.getByTestId("workspace-rail-row-ws-dev");
    const prodLink = prodRow.closest("a");
    const devLink = devRow.closest("a");
    expect(prodLink).not.toBeNull();
    expect(devLink).not.toBeNull();
    expect(prodLink?.getAttribute("href")).toBe("/workspaces/ws-prod");
    expect(devLink?.getAttribute("href")).toBe("/workspaces/ws-dev");
  });

  it("shows the critical_count in the row summary text", () => {
    render(<WorkspacesRail items={items} />);
    expect(
      screen.getByTestId("workspace-rail-row-ws-prod"),
    ).toHaveTextContent("3 crit firings");
  });
});
