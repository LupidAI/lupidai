/**
 * Task 8.1 — ViewTriage tests.
 *
 * Conventions follow the sibling `view-overview.test.tsx`:
 *   - vitest (not jest)
 *   - `vi.spyOn(globalThis, "fetch")` (repo does not ship `nock` for the
 *     frontend even though the plan text suggests it)
 *   - `fireEvent` from `@testing-library/react` (no `user-event`)
 *   - typed `AlertsUrlState` fixture (no `as any`)
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, type ReactNode } from "react";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ViewTriage } from "../view-triage";
import type { AlertsUrlState } from "../_hooks/useAlertsUrlState";

// ─── next/navigation mock ─────────────────────────────────────────────────────
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/workspaces/ws-1/alerts",
  useSearchParams: () => new URLSearchParams("view=triage"),
  useParams: () => ({ ws: "ws-1" }),
}));

// ─── Wrapper + fixtures ───────────────────────────────────────────────────────

function makeWrapper() {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  });
  return function Wrapper({ children }: { children: ReactNode }) {
    return createElement(QueryClientProvider, { client: qc }, children);
  };
}

function makeUrlState(overrides?: Partial<AlertsUrlState>): AlertsUrlState {
  return {
    view: "triage",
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

function notOk(status: number): FakeBody {
  return { ok: false, status, json: () => Promise.resolve({}) };
}

const ALERTS_TWO = {
  alerts: [
    {
      alert_id: "a2",
      severity: "medium",
      title: "Burst",
      rule_id: "r2",
      project_id: "p1",
      device_id: "",
      first_seen_at: new Date().toISOString(),
      status: "firing",
    },
    {
      alert_id: "a1",
      severity: "critical",
      title: "Cedar",
      rule_id: "r1",
      project_id: "p1",
      device_id: "d1",
      first_seen_at: new Date().toISOString(),
      status: "firing",
    },
  ],
  next_cursor: null,
  meta: { filtered_by_rbac: false, total_after_filter: 2 },
};

const ALERTS_EMPTY = {
  alerts: [],
  next_cursor: null,
  meta: { filtered_by_rbac: false, total_after_filter: 0 },
};

// Tracks every POST issued so assertions can verify the action call.
interface CallRecord {
  url: string;
  method: string;
}

function installFetch(
  listBody: unknown,
  ackOk: boolean,
): { calls: CallRecord[] } {
  const calls: CallRecord[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const url = typeof input === "string" ? input : String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ url, method });
    if (method === "POST" && url.includes("/firings/")) {
      return Promise.resolve(
        (ackOk ? ok({ ok: true }) : notOk(500)) as unknown as Response,
      );
    }
    if (url.includes("/alerts")) {
      return Promise.resolve(ok(listBody) as unknown as Response);
    }
    return Promise.resolve(ok({}) as unknown as Response);
  });
  return { calls };
}

afterEach(() => {
  vi.restoreAllMocks();
});

// Mock console.error so React Query's mutation-failure logs don't pollute test
// output (the failed-POST test deliberately triggers one).
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

// ─── Tests ────────────────────────────────────────────────────────────────────

describe("ViewTriage", () => {
  it("renders severity-sorted list (critical before medium) and acks a firing", async () => {
    const { calls } = installFetch(ALERTS_TWO, /* ackOk */ true);

    render(<ViewTriage ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    // Wait for the rows to appear.
    await waitFor(() =>
      expect(screen.getByTestId("triage-row-a1")).toBeInTheDocument(),
    );
    expect(screen.getByTestId("triage-row-a2")).toBeInTheDocument();

    // critical (a1) sorts before medium (a2).
    const rows = screen.getAllByTestId(/^triage-row-/);
    expect(rows[0].getAttribute("data-testid")).toBe("triage-row-a1");
    expect(rows[1].getAttribute("data-testid")).toBe("triage-row-a2");

    // Workspace chip highlighted (active state).
    const wsChip = screen.getByTestId("chip-workspace");
    expect(wsChip).toHaveAttribute("aria-pressed", "true");
    expect(wsChip).toHaveTextContent("Whole workspace");
    // Other chips render as inactive filter indicators.
    expect(screen.getByTestId("chip-project")).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByTestId("chip-endpoint")).toHaveTextContent("Device");

    // Rows are the shared AlertListRow (severity badge + linked title).
    expect(screen.getByTestId("alert-row-a1")).toBeInTheDocument();
    expect(screen.getByTestId("ack-a1")).toHaveTextContent("Acknowledge");
    expect(screen.getByTestId("chip-fleet")).toBeInTheDocument();
    expect(screen.getByTestId("chip-endpoint")).toBeInTheDocument();

    // Click Ack on the critical row → POST is fired.
    fireEvent.click(screen.getByTestId("ack-a1"));
    await waitFor(() => {
      const ackCall = calls.find(
        (c) => c.method === "POST" && c.url.includes("/firings/a1/ack"),
      );
      expect(ackCall).toBeTruthy();
    });
  });

  it("renders the RBAC redaction banner when meta.filtered_by_rbac is true (Task 12.2)", async () => {
    installFetch(
      {
        alerts: [],
        next_cursor: null,
        meta: { filtered_by_rbac: true, total_after_filter: 0 },
      },
      /* ackOk */ true,
    );

    render(<ViewTriage ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await waitFor(() =>
      expect(screen.getByTestId("rbac-redaction-banner")).toBeInTheDocument(),
    );
  });

  it("renders cleanly when the alerts list is empty and survives a failed Ack POST", async () => {
    // Seed an empty list, then verify the empty render. Then seed a fixture
    // with one row to verify the failed-POST path doesn't crash.
    installFetch(ALERTS_EMPTY, /* ackOk */ true);
    const { unmount } = render(<ViewTriage ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });
    // Chips still render; no triage rows.
    await waitFor(() =>
      expect(screen.getByTestId("chip-workspace")).toBeInTheDocument(),
    );
    expect(screen.queryAllByTestId(/^triage-row-/)).toHaveLength(0);
    unmount();

    vi.restoreAllMocks();
    vi.spyOn(console, "error").mockImplementation(() => {});

    const { calls } = installFetch(
      {
        alerts: [
          {
            alert_id: "a1",
            severity: "critical",
            title: "Cedar",
            rule_id: "r1",
            project_id: "p1",
            device_id: "d1",
            first_seen_at: new Date().toISOString(),
            status: "firing",
          },
        ],
        next_cursor: null,
        meta: { filtered_by_rbac: false, total_after_filter: 1 },
      },
      /* ackOk */ false,
    );

    render(<ViewTriage ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await waitFor(() =>
      expect(screen.getByTestId("triage-row-a1")).toBeInTheDocument(),
    );

    fireEvent.click(screen.getByTestId("ack-a1"));

    // Wait for the POST to have happened (the mutation rejects on !ok).
    await waitFor(() => {
      const ackCall = calls.find(
        (c) => c.method === "POST" && c.url.includes("/firings/a1/ack"),
      );
      expect(ackCall).toBeTruthy();
    });

    // Page is still mounted (no crash from the rejection).
    expect(screen.getByTestId("triage-row-a1")).toBeInTheDocument();
  });
});
