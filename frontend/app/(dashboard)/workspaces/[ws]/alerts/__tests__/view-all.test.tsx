/**
 * Task 9.1 — ViewAll tests.
 *
 * Conventions follow `view-overview.test.tsx` / `view-triage.test.tsx`:
 *   - vitest (not jest)
 *   - `vi.spyOn(globalThis, "fetch")` (repo does not ship `nock` for the
 *     frontend even though the plan text suggests it)
 *   - `fireEvent` from `@testing-library/react` (no `@testing-library/user-event`
 *     in `frontend/package.json`)
 *   - typed `AlertsUrlState` fixture (no `as any`)
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, type ReactNode } from "react";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ViewAll } from "../view-all";
import type { AlertsUrlState } from "../_hooks/useAlertsUrlState";

// ─── next/navigation mock ─────────────────────────────────────────────────────
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/workspaces/ws-1/alerts",
  useSearchParams: () => new URLSearchParams("view=all"),
  useParams: () => ({ ws: "ws-1" }),
}));

// ─── Wrapper + fixtures ───────────────────────────────────────────────────────

function makeWrapper() {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
    },
  });
  return function Wrapper({ children }: { children: ReactNode }) {
    return createElement(QueryClientProvider, { client: qc }, children);
  };
}

function makeUrlState(overrides?: Partial<AlertsUrlState>): AlertsUrlState {
  return {
    view: "all",
    window: "7d",
    heatmap: "a",
    scope: { kind: "workspace" },
    setView: vi.fn(),
    setWindow: vi.fn(),
    setHeatmap: vi.fn(),
    setScope: vi.fn(),
    ...overrides,
  };
}

interface FakeBody {
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
}

function ok(body: unknown): FakeBody {
  return { ok: true, status: 200, json: () => Promise.resolve(body) };
}

const ALERTS_TWO = {
  alerts: [
    {
      alert_id: "a1",
      severity: "medium",
      title: "M",
      rule_id: "r1",
      project_id: "p",
      device_id: "",
      first_seen_at: "2026-06-01",
    },
    {
      alert_id: "a2",
      severity: "critical",
      title: "C",
      rule_id: "r2",
      project_id: "p",
      device_id: "",
      first_seen_at: "2026-06-02",
    },
  ],
  next_cursor: null,
  meta: { filtered_by_rbac: false, total_after_filter: 2 },
};

beforeEach(() => {
  vi.spyOn(globalThis, "fetch").mockImplementation((input: unknown) => {
    const url = typeof input === "string" ? input : String(input);
    if (url.includes("/alerts")) {
      return Promise.resolve(ok(ALERTS_TWO) as unknown as Response);
    }
    return Promise.resolve(ok({}) as unknown as Response);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── Tests ────────────────────────────────────────────────────────────────────

describe("ViewAll", () => {
  it("renders the all-firings table and can sort by severity (critical first)", async () => {
    render(<ViewAll ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    // Default sort is by fired-at (newest first) — both rows present.
    await waitFor(() =>
      expect(screen.getByText("M")).toBeInTheDocument(),
    );
    expect(screen.getByText("C")).toBeInTheDocument();

    // Click the severity header → critical sorts first.
    fireEvent.click(screen.getByTestId("sort-severity"));

    const rows = screen.getAllByTestId(/^all-row-/);
    expect(rows[0].getAttribute("data-testid")).toBe("all-row-a2");
    expect(rows[1].getAttribute("data-testid")).toBe("all-row-a1");
  });

  it("renders the RBAC redaction banner when meta.filtered_by_rbac is true (Task 12.2)", async () => {
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation((input: unknown) => {
      const url = typeof input === "string" ? input : String(input);
      if (url.includes("/alerts")) {
        return Promise.resolve(
          ok({
            alerts: [],
            next_cursor: null,
            meta: { filtered_by_rbac: true, total_after_filter: 0 },
          }) as unknown as Response,
        );
      }
      return Promise.resolve(ok({}) as unknown as Response);
    });

    render(<ViewAll ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await waitFor(() =>
      expect(screen.getByTestId("rbac-redaction-banner")).toBeInTheDocument(),
    );
  });

  it("renders the CSV export anchor with the workspace + window in its href", async () => {
    render(<ViewAll ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await screen.findByTestId("all-row-a1");
    const anchor = screen.getByTestId("csv-export");
    expect(anchor.tagName).toBe("A");
    expect(anchor.getAttribute("href")).toBe(
      "/api/v1/workspaces/ws-1/alerts?format=csv&window=7d",
    );
  });

  it("disables Export CSV when the window has no alerts (W6P-T1)", async () => {
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(() =>
      Promise.resolve(
        ok({ alerts: [], next_cursor: null, meta: { filtered_by_rbac: false } }) as unknown as Response,
      ),
    );
    render(<ViewAll ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await screen.findByTestId("all-empty");
    const btn = screen.getByTestId("csv-export");
    expect(btn.tagName).toBe("BUTTON");
    expect(btn).toBeDisabled();
    expect(btn.getAttribute("href")).toBeNull();
  });

  it("keeps Export CSV enabled when only the severity filter empties the list", async () => {
    render(<ViewAll ws="ws-1" url={makeUrlState()} severity="low" />, {
      wrapper: makeWrapper(),
    });

    await screen.findByTestId("all-empty");
    await waitFor(() => expect(screen.getByTestId("csv-export").tagName).toBe("A"));
  });
});
