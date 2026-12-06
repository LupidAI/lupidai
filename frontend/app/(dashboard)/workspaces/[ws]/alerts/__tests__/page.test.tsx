/**
 * WorkspaceAlertsPage — Task 6.2 tests.
 *
 * Covers:
 *   1. Defaults to the Overview view when ?view= is absent.
 *   2. Renders Triage when ?view=triage.
 *   3. Renders All when ?view=all.
 *   4. Shared AlertsToolbar (scope="workspace") + "Alerts" as the only noun.
 *   5. Severity filter round-trips through ?severity= and reaches the view.
 *
 * View bodies are stubbed via vi.mock so this is a pure routing test.
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, beforeEach, vi } from "vitest";
import type { ReactNode } from "react";

// ─── Mocks ──────────────────────────────────────────────────────────────────
const overviewProps = vi.fn();
vi.mock("../view-overview", () => ({
  ViewOverview: (props: { severity?: string; workspaceName?: string }) => {
    overviewProps(props);
    return <div data-testid="overview" />;
  },
}));
vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({
    workspace: { workspace_id: "ws-uuid-1", slug: "ws-1", name: "Engineering" },
  }),
}));
vi.mock("../view-triage", () => ({
  ViewTriage: () => <div data-testid="triage" />,
}));
vi.mock("../view-all", () => ({
  ViewAll: () => <div data-testid="all" />,
}));

let searchParams = new URLSearchParams();
const replaceMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock }),
  usePathname: () => "/workspaces/ws-1/alerts",
  // Factory closure dereferences `searchParams` at call-time, so reassigning
  // the module-level binding between tests works.
  useSearchParams: () => searchParams,
  useParams: () => ({ ws: "ws-1" }),
}));

// Import AFTER mock registration (vitest hoists vi.mock to top).
import Page from "../page";

// ─── Helpers ─────────────────────────────────────────────────────────────────
function wrap(ui: ReactNode) {
  const qc = new QueryClient();
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

// ─── Setup ───────────────────────────────────────────────────────────────────
beforeEach(() => {
  searchParams = new URLSearchParams();
  replaceMock.mockReset();
  overviewProps.mockReset();
});

// ─── Tests ───────────────────────────────────────────────────────────────────
describe("WorkspaceAlertsPage", () => {
  it("renders Overview by default", () => {
    wrap(<Page />);
    expect(screen.getByTestId("overview")).toBeInTheDocument();
    expect(screen.queryByTestId("triage")).not.toBeInTheDocument();
    expect(screen.queryByTestId("all")).not.toBeInTheDocument();
  });

  it("renders Triage when ?view=triage", () => {
    searchParams = new URLSearchParams("view=triage");
    wrap(<Page />);
    expect(screen.getByTestId("triage")).toBeInTheDocument();
    expect(screen.queryByTestId("overview")).not.toBeInTheDocument();
  });

  it("renders All when ?view=all", () => {
    searchParams = new URLSearchParams("view=all");
    wrap(<Page />);
    expect(screen.getByTestId("all")).toBeInTheDocument();
    expect(screen.queryByTestId("overview")).not.toBeInTheDocument();
  });

  it("renders the view-mode toggle and window picker controls", () => {
    wrap(<Page />);
    expect(screen.getByTestId("alerts-view-mode-toggle")).toBeInTheDocument();
    expect(screen.getByTestId("alerts-window-picker")).toBeInTheDocument();
  });

  it("uses the shared workspace toolbar and says Alerts, never firings", () => {
    wrap(<Page />);
    const toolbar = screen.getByTestId("alerts-toolbar");
    expect(toolbar).toHaveAttribute("data-scope", "workspace");
    expect(screen.getByTestId("alerts-window-7d")).toBeInTheDocument();
    expect(screen.getByTestId("severity-filter-critical")).toBeInTheDocument();
    expect(screen.getByTestId("alerts-view-all")).toHaveTextContent("All alerts");
    expect(screen.getByTestId("workspace-alerts-page")).not.toHaveTextContent(/firings?/i);
  });

  it("passes the workspace name and the ?severity= filter to the view", () => {
    searchParams = new URLSearchParams("severity=warn");
    wrap(<Page />);
    // Legacy vocabularies fold onto the one scale (warn → high).
    expect(overviewProps).toHaveBeenLastCalledWith(
      expect.objectContaining({ severity: "high", workspaceName: "Engineering" }),
    );
  });

  it("writes the severity filter to the URL", () => {
    wrap(<Page />);
    fireEvent.click(screen.getByTestId("severity-filter-critical"));
    expect(replaceMock).toHaveBeenCalledWith("/workspaces/ws-1/alerts?severity=critical");
  });
});
