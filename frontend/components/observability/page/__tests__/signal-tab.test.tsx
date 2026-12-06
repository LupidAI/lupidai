/**
 * SignalTab — Task 2.2 tests.
 *
 * Verifies the tab body lists signal-only audit events (deny / anomaly /
 * HITL / state-change) for the current scope and surfaces row clicks
 * back through `onEventClick`. The backend extension is the
 * `?signal=true` query-param on `workspace_audit.rs`; the frontend
 * reshapes `WorkspaceAuditEventsResponse` (`events[]`) into the
 * `{ items: SignalEvent[] }` envelope the component consumes.
 */
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, afterEach } from "vitest";
import type { ReactNode } from "react";

import { SignalTab } from "@/components/observability/page/signal-tab";
import type { WorkspaceAuditEventsResponse } from "@/lib/types";

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>;
}

describe("SignalTab", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders signal events from API and reports click", async () => {
    // Workspace audit response shape — the SignalTab API client reshapes
    // this into `{ items: SignalEvent[] }` in lib/api.ts.
    const body: WorkspaceAuditEventsResponse = {
      workspace_id: "ws-1",
      events: [
        {
          event_id: "e1",
          event_type: "tool_invoked",
          ts: "2026-06-05T14:32:00Z",
          outcome: "deny",
          agent_id: "alice",
          tool: "bash",
          // Minimal fields — render_audit_event returns nullable values
          // for everything else; the SignalTab mapper only reads the
          // fields it derives `kind` / `summary` / `endpoint` from.
        } as unknown as WorkspaceAuditEventsResponse["events"][number],
        {
          event_id: "e2",
          event_type: "anomaly_auth_spike",
          ts: "2026-06-05T14:28:00Z",
          outcome: "allow",
          agent_id: "bob",
          tool: "shell",
        } as unknown as WorkspaceAuditEventsResponse["events"][number],
      ],
      total: 2,
      page_count: 2,
      limit: 100,
      offset: 0,
    };
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );

    const onEventClick = vi.fn();
    render(
      wrap(
        <SignalTab
          workspaceId="ws-1"
          projectId={null}
          filters={{ since: "24h", endpoint: [], fleet: [], kind: [] }}
          onEventClick={onEventClick}
        />,
      ),
    );

    // Wait for the rendered row.
    expect(await screen.findByTestId("signal-row-e1")).toBeInTheDocument();
    expect(screen.getByTestId("signal-row-e2")).toBeInTheDocument();

    // Confirm fetch URL carried signal=true.
    const calledUrl = String(fetchMock.mock.calls[0]?.[0] ?? "");
    expect(calledUrl).toContain("/audit/events");
    expect(calledUrl).toContain("signal=true");

    // Click → callback receives id + null firing_id (no link).
    fireEvent.click(screen.getByTestId("signal-row-e1"));
    await waitFor(() =>
      expect(onEventClick).toHaveBeenCalledWith("e1", null),
    );
  });

  it("renders empty state when API returns no events", async () => {
    const body: WorkspaceAuditEventsResponse = {
      workspace_id: "ws-1",
      events: [],
      total: 0,
      page_count: 0,
      limit: 100,
      offset: 0,
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    render(
      wrap(
        <SignalTab
          workspaceId="ws-1"
          projectId={null}
          filters={{ since: "24h", endpoint: [], fleet: [], kind: [] }}
          onEventClick={vi.fn()}
        />,
      ),
    );

    expect(
      await screen.findByText("No signal events in this window."),
    ).toBeInTheDocument();
  });
});
