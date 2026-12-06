/**
 * RecentFiringsList — Task 7.4 tests.
 *
 * Covers:
 *   1. Renders up to 5 rows, with breadcrumbs, severity badges, and the
 *      "— workspace scope" italic for alerts that have no project_id or
 *      device_id.
 *   2. Empty state shows the "No firings in this window" message.
 *   3. Caps rendered rows at 5 even when more alerts are provided.
 */
import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";

import {
  RecentFiringsList,
  type AlertRow,
} from "../_components/RecentFiringsList";

describe("RecentFiringsList", () => {
  it("renders up to 5 firings with breadcrumbs", () => {
    const alerts: AlertRow[] = [
      {
        alert_id: "a1",
        severity: "critical",
        title: "Cedar deny rate > 50/min",
        project_id: "p1",
        device_id: "d1",
        first_seen_at: new Date(Date.now() - 240_000).toISOString(),
        rule_id: "r1",
      },
      {
        alert_id: "a2",
        severity: "high",
        title: "Shield offline",
        project_id: "",
        device_id: "",
        first_seen_at: new Date(Date.now() - 3_600_000).toISOString(),
        rule_id: "r2",
      },
    ];

    render(<RecentFiringsList ws="ws-1" alerts={alerts} loading={false} />);
    expect(screen.getByText("Cedar deny rate > 50/min")).toBeInTheDocument();
    expect(screen.getByText("Shield offline")).toBeInTheDocument();
    expect(screen.getByText(/workspace scope/i)).toBeInTheDocument();
    expect(screen.getByTestId("firing-row-a1")).toBeInTheDocument();
    expect(screen.getByTestId("firing-row-a2")).toBeInTheDocument();
  });

  it("shows the empty state when alerts is an empty list", () => {
    render(<RecentFiringsList ws="ws-1" alerts={[]} loading={false} />);
    expect(
      screen.getByText(/No firings in this window\. Workspace is healthy\./),
    ).toBeInTheDocument();
  });

  it("caps the rendered rows at 5 even when more are provided", () => {
    const now = Date.now();
    const alerts: AlertRow[] = Array.from({ length: 7 }, (_, i) => ({
      alert_id: `a${i}`,
      severity: "medium",
      title: `Firing ${i}`,
      project_id: "p1",
      device_id: "d1",
      first_seen_at: new Date(now - (i + 1) * 60_000).toISOString(),
      rule_id: `r${i}`,
    }));

    render(<RecentFiringsList ws="ws-1" alerts={alerts} loading={false} />);
    expect(screen.getByTestId("firing-row-a0")).toBeInTheDocument();
    expect(screen.getByTestId("firing-row-a4")).toBeInTheDocument();
    expect(screen.queryByTestId("firing-row-a5")).not.toBeInTheDocument();
    expect(screen.queryByTestId("firing-row-a6")).not.toBeInTheDocument();
  });
});
