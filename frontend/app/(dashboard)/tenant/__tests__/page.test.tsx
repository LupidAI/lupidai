import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, it, expect, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AccessDeniedError } from "@/lib/errors";
import { AccessDeniedBoundary } from "@/components/access-denied-boundary";
import type { RiskResponse, TenantFreezeActive } from "@/lib/types";

const workspacesList = vi.fn().mockResolvedValue({ workspaces: [] });
const effectiveActions = vi.fn().mockResolvedValue({
  tenant_id: "t1", actions: [], role: null, expires_at: null, computed_at: "2026-01-01T00:00:00Z",
});
const freezeGetActive = vi.fn();
const tenantGet = vi.fn();
const riskTenant = vi.fn();
const fleetHealth = vi.fn();

// UX-15 — most tests stub the freeze control; the access-denied and layout
// tests flip this flag to mount the real component.
const flags = vi.hoisted(() => ({ realFreeze: false }));

vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { list: (...args: unknown[]) => workspacesList(...args) },
    tenant: {
      get: (...args: unknown[]) => tenantGet(...args),
      operators: { list: vi.fn().mockResolvedValue({ operators: [] }) },
    },
    observability: { risk: { tenant: () => riskTenant() } },
    agents: { engineFleetHealth: () => fleetHealth() },
    me: {
      effectiveActions: (...args: unknown[]) => effectiveActions(...args),
      home: vi.fn().mockResolvedValue({ landing: { path: "/workspaces" } }),
    },
    tenantFreeze: {
      getActive: (...args: unknown[]) => freezeGetActive(...args),
      freeze: vi.fn(),
      unfreeze: vi.fn(),
    },
  },
}));

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "t1" } }, status: "authenticated" }),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/tenant",
}));

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}));

// The Team card reads the identity-provider directory (`/api/auth/users`)
// via `apiFetch`, same call the Team page makes. Stub it.
vi.mock("@/lib/utils", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/utils")>();
  return {
    ...actual,
    apiFetch: vi.fn().mockResolvedValue({ users: [] }),
  };
});

vi.mock("@/components/break-glass-active-widget", () => ({
  BreakGlassActiveWidget: () => <div data-testid="bg-widget-stub" />,
}));
vi.mock("@/components/tenant/tenant-freeze-control", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/tenant/tenant-freeze-control")>();
  return {
    TenantFreezeControl: (props: { placement?: string; tenantName?: string | null }) =>
      flags.realFreeze ? (
        <actual.TenantFreezeControl {...(props as Parameters<typeof actual.TenantFreezeControl>[0])} />
      ) : (
        <div data-testid={`tenant-freeze-control-stub-${props.placement ?? "any"}`} />
      ),
  };
});
vi.mock("@/components/tenant/operators-table", () => ({
  OperatorsTable: () => <div data-testid="operators-table-stub" />,
}));
vi.mock("@/components/tenant/workspaces-grid-card", () => ({
  WorkspacesGridCard: () => <div data-testid="workspaces-grid-stub" />,
}));
vi.mock("@/components/tenant/tenant-stat-strip", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/tenant/tenant-stat-strip")>();
  return {
    ...actual,
    TenantStatStrip: () => <div data-testid="tenant-stat-strip-stub" />,
  };
});
vi.mock("@/components/tenant/tenant-trend-card", () => ({
  TenantTrendCard: () => <div data-testid="tenant-trend-stub" />,
}));
vi.mock("@/components/engine-fleet-rollup", () => ({
  EngineFleetRollup: () => <div data-testid="engine-fleet-stub" />,
}));

const EMPTY_BREAKDOWN = {
  shield: { band: "ok" as const, counts: {} },
  alerts: { band: "ok" as const, counts: {} },
  anomaly: { band: "ok" as const, counts: {} },
  hitl: { band: "ok" as const, counts: {} },
};

function risk(over: Partial<RiskResponse> = {}): RiskResponse {
  return {
    self: { band: "ok", breakdown: EMPTY_BREAKDOWN, band_changed_at: null, sparkline_24h: [] },
    children: [],
    ...over,
  };
}

const FLEET_OK = { total: 2, in_sync: 2, pending: 0, stale: 0, drifted: 0, never_heartbeated: 0 };

async function renderPage({ boundary = false }: { boundary?: boolean } = {}) {
  const Page = (await import("@/app/(dashboard)/tenant/page")).default;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const tree = boundary ? (
    <AccessDeniedBoundary>
      <Page />
    </AccessDeniedBoundary>
  ) : (
    <Page />
  );
  return render(<QueryClientProvider client={qc}>{tree}</QueryClientProvider>);
}

/** Document-order index of each test-id under the overview wrapper. */
function order(ids: string[]): number[] {
  const all = Array.from(
    screen.getByTestId("tenant-overview").querySelectorAll("[data-testid]"),
  ).map((el) => el.getAttribute("data-testid"));
  return ids.map((id) => all.indexOf(id));
}

describe("TenantHomePage", () => {
  beforeEach(() => {
    flags.realFreeze = false;
    workspacesList.mockReset().mockResolvedValue({ workspaces: [] });
    tenantGet.mockReset().mockResolvedValue({
      tenant_id: "t1", name: "Acme Corp", tier: "team", created_at: "", updated_at: "",
    });
    riskTenant.mockReset().mockResolvedValue(risk());
    fleetHealth.mockReset().mockResolvedValue(FLEET_OK);
    effectiveActions.mockReset().mockResolvedValue({
      tenant_id: "t1", actions: [], role: null, expires_at: null, computed_at: "2026-01-01T00:00:00Z",
    });
    freezeGetActive.mockReset().mockResolvedValue(null);
  });

  it("leads with the tenant name and the KPI row; freeze is never first", async () => {
    await renderPage();

    // The full-viewport <ObservabilityPage scope="tenant"> stays gone.
    expect(screen.queryByTestId("tenant-observability-mounted")).toBeNull();

    const header = screen.getByTestId("tenant-overview-header");
    await waitFor(() => expect(header).toHaveTextContent("Acme Corp"));
    expect(header.querySelector("h1")).toHaveTextContent("Acme Corp");

    const [headerIdx, kpis, attention, trend, ws, team, danger] = order([
      "tenant-overview-header",
      "tenant-stat-strip-stub",
      "tenant-attention",
      "tenant-trend-stub",
      "workspaces-grid-stub",
      "operators-table-stub",
      "tenant-freeze-control-stub-danger-zone",
    ]);
    for (const i of [headerIdx, kpis, attention, trend, ws, team, danger]) expect(i).toBeGreaterThanOrEqual(0);
    expect(headerIdx).toBeLessThan(kpis);
    expect(kpis).toBeLessThan(attention);
    expect(attention).toBeLessThan(trend);
    expect(trend).toBeLessThan(ws);
    expect(ws).toBeLessThan(team);
    // The Danger zone is the last thing on the page.
    expect(danger).toBeGreaterThan(team);
    // Only the (frozen-only) banner slot may precede the KPIs.
    expect(order(["tenant-freeze-control-stub-banner"])[0]).toBeLessThan(kpis);

    // Preserved anchors.
    expect(screen.getByTestId("tenant-overview")).toBeInTheDocument();
    expect(screen.getByTestId("engine-fleet-stub")).toBeInTheDocument();
    expect(screen.getByTestId("bg-widget-stub")).toBeInTheDocument();
  });

  it("falls back to a plain title when the tenant name can't be read", async () => {
    tenantGet.mockRejectedValue(new Error("boom"));
    await renderPage();
    await waitFor(() =>
      expect(screen.getByTestId("tenant-overview-header")).toHaveTextContent("Tenant overview"),
    );
  });

  it("shows an all-clear row when nothing needs attention", async () => {
    await renderPage();
    expect(await screen.findByTestId("tenant-attention-all-clear")).toHaveTextContent(
      "Nothing needs attention right now.",
    );
  });

  it("never shows the all-clear when risk failed and the fleet has nothing to report", async () => {
    riskTenant.mockRejectedValue(new Error("risk down"));
    await renderPage();
    expect(await screen.findByTestId("tenant-attention-partial")).toHaveTextContent(
      "not everything could be checked",
    );
    expect(screen.queryByTestId("tenant-attention-all-clear")).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
    expect(screen.getByTestId("tenant-attention-risk-unavailable")).toBeInTheDocument();
    expect(screen.queryByTestId("tenant-attention-fleet-unavailable")).toBeNull();
  });

  it("says when only the fleet failed instead of dropping it silently", async () => {
    fleetHealth.mockRejectedValue(new Error("fleet down"));
    await renderPage();
    expect(await screen.findByTestId("tenant-attention-partial")).toBeInTheDocument();
    expect(screen.queryByTestId("tenant-attention-all-clear")).toBeNull();
    expect(screen.getByTestId("tenant-attention-fleet-unavailable")).toHaveTextContent(
      "Enforcement-fleet status is unavailable",
    );
    expect(screen.queryByTestId("tenant-attention-risk-unavailable")).toBeNull();
  });

  it("keeps listing what loaded, with the note, when one source failed", async () => {
    fleetHealth.mockRejectedValue(new Error("fleet down"));
    riskTenant.mockResolvedValue(
      risk({
        self: {
          band: "high",
          band_changed_at: null,
          sparkline_24h: [],
          breakdown: { ...EMPTY_BREAKDOWN, alerts: { band: "high", counts: { critical_count: 1 } } },
        },
      }),
    );
    await renderPage();
    const list = await screen.findByTestId("tenant-attention-list");
    expect(within(list).getByTestId("tenant-attention-alerts-critical")).toBeInTheDocument();
    expect(screen.getByTestId("tenant-attention-fleet-unavailable")).toBeInTheDocument();
  });

  it("shows the unavailable message when both sources failed", async () => {
    riskTenant.mockRejectedValue(new Error("risk down"));
    fleetHealth.mockRejectedValue(new Error("fleet down"));
    await renderPage();
    expect(await screen.findByTestId("tenant-attention-unavailable")).toBeInTheDocument();
    expect(screen.queryByTestId("tenant-attention-all-clear")).toBeNull();
  });

  it("lists risk drivers, off-policy enforcement points and at-risk workspaces, worst first", async () => {
    riskTenant.mockResolvedValue(
      risk({
        self: {
          band: "high",
          band_changed_at: null,
          sparkline_24h: [],
          breakdown: {
            ...EMPTY_BREAKDOWN,
            alerts: { band: "high", counts: { critical_count: 2, high_count: 0 } },
            hitl: { band: "medium", counts: { waiting_long_count: 1 } },
          },
        },
        children: [
          { id: "w-med", name: "Payments", kind: "workspace", band: "medium", breakdown: EMPTY_BREAKDOWN, band_changed_at: null },
          { id: "w-ok", name: "Quiet", kind: "workspace", band: "ok", breakdown: EMPTY_BREAKDOWN, band_changed_at: null },
          { id: "w-crit", name: "Edge", kind: "workspace", band: "critical", breakdown: EMPTY_BREAKDOWN, band_changed_at: null },
        ],
      }),
    );
    fleetHealth.mockResolvedValue({ ...FLEET_OK, stale: 1, drifted: 1 });

    await renderPage();

    const list = await screen.findByTestId("tenant-attention-list");
    expect(within(list).getByTestId("tenant-attention-alerts-critical")).toHaveTextContent("2 critical alerts");
    expect(within(list).getByTestId("tenant-attention-approvals-waiting")).toHaveTextContent(
      "1 approval waiting a long time",
    );
    expect(within(list).getByTestId("tenant-attention-fleet-outdated")).toHaveTextContent(
      "2 enforcement points on an old policy",
    );
    expect(within(list).queryByTestId("tenant-attention-alerts-high")).toBeNull();

    const wsRows = within(list).getAllByTestId("tenant-attention-workspace");
    expect(wsRows.map((r) => r.textContent)).toEqual([
      expect.stringContaining("Edge"),
      expect.stringContaining("Payments"),
    ]);
    expect(within(wsRows[0]!).getByRole("link")).toHaveAttribute("href", "/workspaces/w-crit");
    expect(list).not.toHaveTextContent("Quiet");
  });

  it("falls back to include=member when include=all 403s (scoped operator)", async () => {
    // First call (include=all) is denied; the page must retry with
    // include=member and render the overview rather than surfacing the 403.
    workspacesList
      .mockReset()
      .mockImplementationOnce((params: { include?: string }) => {
        expect(params.include).toBe("all");
        return Promise.reject(new AccessDeniedError("include=all requires tenant.workspace.list"));
      })
      .mockImplementationOnce((params: { include?: string }) => {
        expect(params.include).toBe("member");
        return Promise.resolve({ workspaces: [] });
      });

    await renderPage();

    await waitFor(() => expect(workspacesList).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId("tenant-overview")).toBeInTheDocument();
    expect(screen.queryByTestId("tenant-overview-error")).toBeNull();
  });

  // UX-15 — the freeze widget's 403 must never blank the tenant overview.
  it("an admin without break-glass sees the overview and never calls freeze/active", async () => {
    flags.realFreeze = true;
    effectiveActions.mockResolvedValue({
      tenant_id: "t1", actions: ["TenantWorkspaceList"], role: "TenantAdmin", expires_at: null, computed_at: "2026-01-01T00:00:00Z",
    });
    freezeGetActive.mockRejectedValue(new AccessDeniedError("requires platform_read role"));

    await renderPage({ boundary: true });

    await waitFor(() => expect(effectiveActions).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(freezeGetActive).not.toHaveBeenCalled();
    expect(screen.getByTestId("tenant-overview")).toBeInTheDocument();
    expect(screen.queryByTestId("access-denied-panel")).toBeNull();
    expect(screen.queryByTestId("tenant-emergency-controls")).toBeNull();
  });

  it("a freeze/active 403 degrades only the widget, even for a break-glass holder", async () => {
    flags.realFreeze = true;
    effectiveActions.mockResolvedValue({
      tenant_id: "t1", actions: ["TenantWorkspaceBreakGlass"], role: "TenantSuperAdmin", expires_at: null, computed_at: "2026-01-01T00:00:00Z",
    });
    freezeGetActive.mockRejectedValue(new AccessDeniedError("requires platform_read role"));

    await renderPage({ boundary: true });

    await waitFor(() => expect(freezeGetActive).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getByTestId("tenant-overview")).toBeInTheDocument();
    expect(screen.queryByTestId("access-denied-panel")).toBeNull();
  });

  it("a break-glass holder sees the Danger zone at the bottom, after the KPIs, when not frozen", async () => {
    flags.realFreeze = true;
    effectiveActions.mockResolvedValue({
      tenant_id: "t1", actions: ["TenantWorkspaceBreakGlass"], role: "TenantSuperAdmin", expires_at: null, computed_at: "2026-01-01T00:00:00Z",
    });

    await renderPage();

    const zone = await screen.findByTestId("tenant-emergency-controls");
    expect(zone).toHaveTextContent("Danger zone");
    expect(screen.queryByTestId("tenant-freeze-banner")).toBeNull();
    const [kpis, team, danger] = order(["tenant-stat-strip-stub", "operators-table-stub", "tenant-emergency-controls"]);
    expect(danger).toBeGreaterThan(kpis);
    expect(danger).toBeGreaterThan(team);
  });

  it("a frozen tenant shows the red banner first, with Unfreeze, and no Danger zone", async () => {
    flags.realFreeze = true;
    effectiveActions.mockResolvedValue({
      tenant_id: "t1", actions: ["TenantWorkspaceBreakGlass"], role: "TenantSuperAdmin", expires_at: null, computed_at: "2026-01-01T00:00:00Z",
    });
    const active: TenantFreezeActive = {
      freeze_id: "f1",
      frozen_by_email: "sec@example.com",
      reason: "Active incident, freezing now",
      frozen_at: "2026-07-11T10:00:00Z",
      frozen_agent_ids: ["a1"],
    };
    freezeGetActive.mockResolvedValue(active);

    await renderPage();

    const banner = await screen.findByTestId("tenant-freeze-banner");
    expect(banner).toHaveAttribute("role", "alert");
    expect(screen.getByTestId("tenant-unfreeze-trigger")).toBeInTheDocument();
    expect(screen.queryByTestId("tenant-emergency-controls")).toBeNull();
    const [bannerIdx, header, kpis] = order(["tenant-freeze-banner", "tenant-overview-header", "tenant-stat-strip-stub"]);
    expect(bannerIdx).toBeLessThan(header);
    expect(bannerIdx).toBeLessThan(kpis);
  });
});
