/**
 * UX-15 — access-denied blast radius.
 *
 * A 403 escalates to the full-page `<AccessDeniedPanel>` only when the query
 * is actually observed by something on screen AND has not opted out with
 * `meta: { accessDenied: "local" }`. Prefetch-only 403s and widget-local
 * 403s degrade nothing but themselves.
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider, useMutation, useQuery } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const nav = vi.hoisted(() => ({ pathname: "/workspaces/ws-1" }))

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => nav.pathname,
}))

vi.mock("@/lib/api", () => ({
  api: { me: { home: vi.fn().mockResolvedValue({ landing: { path: "/workspaces" } }) } },
}))

import {
  ACCESS_DENIED_LOCAL,
  AccessDeniedBoundary,
} from "@/components/access-denied-boundary"
import {
  AccessDeniedPanel,
  REQUIRED_LABELS,
  describeRequired,
  humanizeRequired,
  requiredFromReason,
} from "@/components/access-denied-panel"
import { AccessDeniedError } from "@/lib/errors"

function setup(children: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const utils = render(
    <QueryClientProvider client={qc}>
      <AccessDeniedBoundary>
        <div data-testid="page">{children}</div>
      </AccessDeniedBoundary>
    </QueryClientProvider>,
  )
  return { qc, ...utils }
}

function deny(reason = "requires platform_read role", scope?: { kind: string; id: string }) {
  return () => Promise.reject(new AccessDeniedError(reason, scope))
}

function Observed({ local = false }: { local?: boolean }) {
  const q = useQuery({
    queryKey: ["observed", local],
    queryFn: deny(),
    meta: local ? { accessDenied: ACCESS_DENIED_LOCAL } : undefined,
  })
  return <div data-testid="widget">{q.isError ? "widget denied" : "widget ok"}</div>
}

beforeEach(() => {
  nav.pathname = "/workspaces/ws-1"
})

describe("AccessDeniedListener blast radius", () => {
  it("escalates a 403 from an observed query to the full-page panel", async () => {
    setup(<Observed />)
    expect(await screen.findByTestId("access-denied-panel")).toBeInTheDocument()
    expect(screen.queryByTestId("page")).toBeNull()
  })

  it("does not escalate a 403 from a prefetch-only query (no observers)", async () => {
    const { qc } = setup(<span>content</span>)
    await act(async () => {
      await qc.prefetchQuery({ queryKey: ["prefetched"], queryFn: deny() })
    })
    expect(qc.getQueryState(["prefetched"])?.status).toBe("error")
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
    expect(screen.getByTestId("page")).toHaveTextContent("content")
  })

  it("does not escalate a 403 from a query marked meta.accessDenied = 'local'", async () => {
    setup(<Observed local />)
    expect(await screen.findByText("widget denied")).toBeInTheDocument()
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
  })

  it("still escalates a mutation 403, unless the mutation is marked local", async () => {
    function Mut({ local }: { local: boolean }) {
      const m = useMutation({
        mutationFn: deny(),
        meta: local ? { accessDenied: ACCESS_DENIED_LOCAL } : undefined,
      })
      return (
        <button type="button" onClick={() => m.mutate()}>
          {local ? "local" : "global"}
        </button>
      )
    }
    setup(
      <>
        <Mut local />
        <Mut local={false} />
      </>,
    )
    fireEvent.click(screen.getByText("local"))
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
    fireEvent.click(screen.getByText("global"))
    await waitFor(() => expect(screen.getByTestId("access-denied-panel")).toBeInTheDocument())
  })
})

describe("AccessDeniedPanel copy", () => {
  it("names the required role in plain words and who can grant it", () => {
    render(<AccessDeniedPanel reason="requires platform_read role" />)
    expect(screen.getByTestId("access-denied-required")).toHaveTextContent(
      "This needs the Platform super-admin role.",
    )
    expect(screen.getByTestId("access-denied-panel")).toHaveTextContent(
      "Ask a tenant owner or admin to grant it.",
    )
    // Raw backend reason kept as the secondary line.
    expect(screen.getByTestId("access-denied-reason")).toHaveTextContent(
      "requires platform_read role",
    )
    expect(screen.getByTestId("access-denied-go-home")).toBeInTheDocument()
    expect(screen.getByTestId("access-denied-switch-workspace")).toBeInTheDocument()
  })

  it("keeps the backend reason and scope label when no role can be parsed", () => {
    render(
      <AccessDeniedPanel
        reason="Your role no longer allows reading audit events."
        scopeLabel="Project: p1"
      />,
    )
    expect(screen.queryByTestId("access-denied-required")).toBeNull()
    expect(screen.getByTestId("access-denied-ask")).toHaveTextContent(
      "Ask a tenant owner or admin if you need access.",
    )
    expect(screen.getByTestId("access-denied-panel")).toHaveTextContent(
      "Your role no longer allows reading audit events.",
    )
    expect(screen.getByTestId("access-denied-panel")).toHaveTextContent("Project: p1")
  })

  it("hides 'Switch workspace' at tenant scope", () => {
    render(<AccessDeniedPanel reason="permission denied" scopeKind="tenant" />)
    expect(screen.queryByTestId("access-denied-switch-workspace")).toBeNull()
    expect(screen.getByTestId("access-denied-go-home")).toBeInTheDocument()
  })

  it("hides 'Switch workspace' on /tenant pages even without a scope payload", () => {
    nav.pathname = "/tenant/settings"
    render(<AccessDeniedPanel reason="permission denied" />)
    expect(screen.queryByTestId("access-denied-switch-workspace")).toBeNull()
  })

  it("parses and humanises required tokens", () => {
    expect(requiredFromReason("requires platform_read role")).toBe("platform_read")
    expect(requiredFromReason("include=all requires tenant.workspace.list.")).toBe(
      "tenant.workspace.list",
    )
    expect(requiredFromReason("permission denied")).toBeNull()
    expect(humanizeRequired("WorkspaceOwner")).toBe("Owner")
    expect(humanizeRequired("ProjectPolicyWrite")).toBe("Project policy write")
    expect(humanizeRequired("audit_read")).toBe("Audit read")
    expect(requiredFromReason("requires role tenantadmin")).toBe("tenantadmin")
    expect(requiredFromReason("requires the Admin role")).toBe("Admin")
  })

  // W1P-T2 — every map entry must read as a sentence, not "the See every
  // workspace in the tenant permission".
  it.each(Object.entries(REQUIRED_LABELS))(
    "renders a grammatical sentence for %s",
    (key, entry) => {
      const sentence = describeRequired(key)
      if (entry.kind === "role") {
        expect(sentence).toBe(`This needs the ${entry.label} role.`)
        // Role labels are names: capitalised, no verb phrase.
        expect(entry.label).toMatch(/^[A-Z][A-Za-z -]+$/)
      } else {
        expect(sentence).toBe(`This needs permission to ${entry.phrase}.`)
        // Verb phrases continue the sentence: lower-case start, no full stop.
        expect(entry.phrase).toMatch(/^[a-z][^.]*$/)
      }
      expect(sentence).not.toMatch(/role role|permission permission|the [A-Z][^.]* permission\.$/)
    },
  )

  it("uses the role / action sentence in the rendered panel", () => {
    const cases: Array<[string, string]> = [
      ["include=all requires tenant.workspace.list.", "This needs permission to see every workspace in the tenant."],
      ["requires tenantowner", "This needs the Tenant owner role."],
      ["requires TenantWorkspaceBreakGlass", "This needs permission to use the tenant's emergency controls."],
      ["requires Admin role", "This needs the Admin role."],
      ["requires SuperAdmin.", "This needs the Platform super-admin role."],
      ["requires role WorkspaceOwner", "This needs the Owner role."],
    ]
    for (const [reason, expected] of cases) {
      const { unmount } = render(<AccessDeniedPanel reason={reason} />)
      expect(screen.getByTestId("access-denied-required")).toHaveTextContent(expected)
      expect(screen.getByTestId("access-denied-ask")).toHaveTextContent(
        "Ask a tenant owner or admin to grant it.",
      )
      unmount()
    }
  })

  it("names a known backend action as a permission", () => {
    render(<AccessDeniedPanel reason="requires ProjectPoliciesWrite" />)
    expect(screen.getByTestId("access-denied-required")).toHaveTextContent(
      "This needs the \u201cProject policies write\u201d permission.",
    )
    // A PascalCase word that is not a real action is not trusted.
    expect(describeRequired("ProjectPolicyWrite")).toBeNull()
  })

  it("prefers an explicit `required` prop, with the same allow-list", () => {
    render(<AccessDeniedPanel reason="permission denied" required="workspace_admin" />)
    expect(screen.getByTestId("access-denied-required")).toHaveTextContent(
      "This needs the Admin role.",
    )
  })

  it.each([
    "requires a platform role",
    "requires role X",
    "requires the project to be an endpoint project",
    "requires live data",
    "permission denied",
  ])("falls back to the generic line for a vague reason: %s", (reason) => {
    render(<AccessDeniedPanel reason={reason} />)
    expect(screen.queryByTestId("access-denied-required")).toBeNull()
    expect(screen.getByTestId("access-denied-ask")).toHaveTextContent(
      "Ask a tenant owner or admin if you need access.",
    )
    // The raw reason stays visible as the secondary line.
    expect(screen.getByTestId("access-denied-reason")).toHaveTextContent(reason)
  })
})
