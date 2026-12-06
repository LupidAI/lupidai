/**
 * DevicesRail — Task 3.3 tests.
 *
 * Covers the LEFT RAIL component used at fleet scope on the Observability
 * page. The rail lists devices ranked worst-band-first and links each row
 * to the per-device detail page.
 *
 * Asserts:
 *   1. Each `RiskChildRow` renders with testid `device-rail-row-${id}`.
 *   2. Rows are sorted worst-band-first (critical before medium) regardless
 *      of input order.
 *   3. Critical rows pick up the red left-border accent class.
 *   4. Every row is wrapped in a Next.js `<Link>` pointing at
 *      `/devices/${id}`.
 */
import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { DevicesRail } from "@/components/observability/page/rail/devices-rail";
import type { RiskChildRow } from "@/lib/types";

const items: RiskChildRow[] = [
  // NOTE: medium first in input — sort must move d-high ahead of d-low.
  {
    id: "d-low",
    name: "laptop-two",
    kind: "device",
    band: "medium",
    breakdown: {
      shield: { band: "ok", counts: {} },
      alerts: { band: "ok", counts: {} },
      anomaly: { band: "ok", counts: {} },
      hitl: { band: "ok", counts: {} },
    },
    band_changed_at: null,
  },
  {
    id: "d-high",
    name: "laptop-zero",
    kind: "device",
    band: "critical",
    breakdown: {
      shield: { band: "ok", counts: {} },
      alerts: { band: "critical", counts: { critical_count: 2 } },
      anomaly: { band: "ok", counts: {} },
      hitl: { band: "ok", counts: {} },
    },
    band_changed_at: null,
  },
];

describe("DevicesRail", () => {
  it("renders one row per device with stable testids", () => {
    render(<DevicesRail items={items} />);
    expect(screen.getByTestId("device-rail-row-d-high")).toBeInTheDocument();
    expect(screen.getByTestId("device-rail-row-d-low")).toBeInTheDocument();
  });

  it("orders rows worst-band-first (critical before medium)", () => {
    render(<DevicesRail items={items} />);
    const rows = screen.getAllByTestId(/device-rail-row-/);
    expect(rows.map((r) => r.getAttribute("data-testid"))).toEqual([
      "device-rail-row-d-high",
      "device-rail-row-d-low",
    ]);
  });

  it("applies the red left-border accent class to the critical row", () => {
    render(<DevicesRail items={items} />);
    const critical = screen.getByTestId("device-rail-row-d-high");
    expect(critical.className).toMatch(/border-red-/);
  });

  it("wraps each row in a Next.js Link pointing at /devices/${id}", () => {
    render(<DevicesRail items={items} />);
    const highRow = screen.getByTestId("device-rail-row-d-high");
    const lowRow = screen.getByTestId("device-rail-row-d-low");
    const highLink = highRow.closest("a");
    const lowLink = lowRow.closest("a");
    expect(highLink).not.toBeNull();
    expect(lowLink).not.toBeNull();
    expect(highLink?.getAttribute("href")).toBe("/devices/d-high");
    expect(lowLink?.getAttribute("href")).toBe("/devices/d-low");
  });
});
