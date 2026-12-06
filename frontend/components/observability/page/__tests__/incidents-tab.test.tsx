/**
 * IncidentsTab — Task 2.1 tests.
 *
 * Verifies the tab body renders incidents from the API and surfaces
 * row clicks back through `onIncidentClick`. Backend route returns
 * `{ incidents, count }` when called with `group_by=incident`; see R41
 * for the backend extension.
 */
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, afterEach } from "vitest";
import type { ReactNode } from "react";

import { IncidentsTab } from "@/components/observability/page/incidents-tab";
import type { IncidentsResponse } from "@/lib/types";

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>;
}

describe("IncidentsTab", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it("makes no request and renders the unavailable note until R41 ships (flag unset)", () => {
    vi.stubEnv("NEXT_PUBLIC_INCIDENT_GROUPING", "");
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    render(
      wrap(
        <IncidentsTab
          workspaceId="ws-1"
          projectId={null}
          filters={{ since: "24h", endpoint: [], fleet: [], kind: [] }}
          onIncidentClick={vi.fn()}
        />,
      ),
    );

    expect(screen.getByTestId("incidents-unavailable")).toBeInTheDocument();
    expect(screen.queryByText(/loading incidents/i)).not.toBeInTheDocument();
    // The backend has no `GET /alerts?group_by=incident` route yet; calling
    // it 404s and spams the console. The gate must suppress the call entirely.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("renders incidents from API and opens panel on click", async () => {
    vi.stubEnv("NEXT_PUBLIC_INCIDENT_GROUPING", "1");
    const body: IncidentsResponse = {
      incidents: [
        {
          id: "i1",
          ts: "2026-06-05T14:32:00Z",
          endpoint: "alice-laptop",
          agent: "claude",
          severity: "high",
          event_count: 3,
          sequence: "secrets → bash denied → HITL",
        },
      ],
      count: 1,
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const onIncidentClick = vi.fn();
    render(
      wrap(
        <IncidentsTab
          workspaceId="ws-1"
          projectId={null}
          filters={{ since: "24h", endpoint: [], fleet: [], kind: [] }}
          onIncidentClick={onIncidentClick}
        />,
      ),
    );

    expect(await screen.findByText("alice-laptop")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("incident-row-i1"));
    await waitFor(() =>
      expect(onIncidentClick).toHaveBeenCalledWith("i1"),
    );
  });
});
