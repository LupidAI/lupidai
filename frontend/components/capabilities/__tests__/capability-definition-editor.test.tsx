/**
 * R41 — capability-definition editor RTL test.
 *
 * Proves the #1 footgun is handled: the push MERGES the new capability into
 * the existing `spec.capabilities` block (rather than replacing it), and the
 * pushed manifest always carries `default_enabled` + `risk`. Also exercises
 * the pushToken → push(Bearer) flow and the customer_visible ⇒ display guard.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import yaml from "js-yaml"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  CreateRevisionBody,
  ManifestJson,
  ProjectManifestResponse,
} from "@/lib/types"

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const currentManifestMock = vi.fn()
const pushTokenMock = vi.fn()
const pushMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    revisions: {
      currentManifest: (...a: unknown[]) => currentManifestMock(...a),
      pushToken: (...a: unknown[]) => pushTokenMock(...a),
      push: (...a: unknown[]) => pushMock(...a),
    },
  },
}))

import { CapabilityDefinitionEditor } from "@/components/capabilities/capability-definition-editor"

// Live manifest with caps [A, B] — proves the merge keeps both and adds C.
const MANIFEST: ManifestJson = {
  apiVersion: "lupid.dev/v1",
  kind: "AgentManifest",
  metadata: { name: "acme-copilot" },
  spec: {
    runtime: { binding_mode: "orchestrator" },
    capabilities: [
      { id: "cap_a", default_enabled: true, risk: "low" },
      { id: "cap_b", default_enabled: false, risk: "high" },
    ],
  },
}

const MANIFEST_RESP: ProjectManifestResponse = {
  manifest_yaml: yaml.dump(MANIFEST),
  manifest_json: MANIFEST,
  revision_id: "rev-parent-1",
  revision_status: "live",
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  currentManifestMock.mockResolvedValue(MANIFEST_RESP)
  pushTokenMock.mockResolvedValue({
    token: "push-jwt-xyz",
    expires_at: "2026-06-10T01:00:00Z",
    agent_id: "agent-1",
    jti: "jti-1",
  })
  pushMock.mockResolvedValue({
    revision_id: "rev-new-2",
    state: "awaiting_approval",
    manifest_hash_hex: "deadbeef",
    validation_issues: [],
  })
})

describe("CapabilityDefinitionEditor", () => {
  it("merges the new capability into the existing block and pushes via Bearer token", async () => {
    const onOpenChange = vi.fn()
    const onPushed = vi.fn()
    render(
      wrap(
        <CapabilityDefinitionEditor
          open
          onOpenChange={onOpenChange}
          wsId="ws-1"
          projectId="proj-1"
          agentId="agent-1"
          existingCapIds={["cap_a", "cap_b"]}
          onPushed={onPushed}
        />,
      ),
    )

    fireEvent.change(screen.getByTestId("cap-field-id"), {
      target: { value: "cap_c" },
    })
    fireEvent.change(screen.getByTestId("cap-field-risk"), {
      target: { value: "medium" },
    })

    fireEvent.click(screen.getByTestId("cap-form-submit"))

    await waitFor(() => expect(pushMock).toHaveBeenCalledTimes(1))

    // Mint happened before push.
    expect(pushTokenMock).toHaveBeenCalledWith("agent-1")

    // push(body, token) — token is the minted Bearer.
    const [body, token] = pushMock.mock.calls[0] as [CreateRevisionBody, string]
    expect(token).toBe("push-jwt-xyz")
    expect(body.parent_revision_id).toBe("rev-parent-1")
    expect(body.proposed_via).toBe("console")

    // The pushed YAML must contain A, B AND the new C (merge, not replace),
    // each with default_enabled + risk present, and binding_mode preserved.
    const pushed = yaml.load(body.manifest_yaml) as ManifestJson
    expect(pushed.spec.runtime.binding_mode).toBe("orchestrator")
    const caps = pushed.spec.capabilities ?? []
    const ids = caps.map((c) => c.id).sort()
    expect(ids).toEqual(["cap_a", "cap_b", "cap_c"])
    const c = caps.find((x) => x.id === "cap_c")!
    expect(c.risk).toBe("medium")
    expect(c.default_enabled).toBe(true)
    // Every cap carries the two manifest-required fields.
    for (const cap of caps) {
      expect(typeof cap.default_enabled).toBe("boolean")
      expect(["low", "medium", "high"]).toContain(cap.risk)
    }

    expect(onPushed).toHaveBeenCalledWith({
      state: "awaiting_approval",
      revisionId: "rev-new-2",
    })
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it("blocks submit when customer_visible is on without a display label", async () => {
    render(
      wrap(
        <CapabilityDefinitionEditor
          open
          onOpenChange={vi.fn()}
          wsId="ws-1"
          projectId="proj-1"
          agentId="agent-1"
          existingCapIds={[]}
        />,
      ),
    )

    fireEvent.change(screen.getByTestId("cap-field-id"), {
      target: { value: "cap_x" },
    })
    fireEvent.click(screen.getByTestId("cap-field-customer-visible"))
    fireEvent.click(screen.getByTestId("cap-form-submit"))

    expect(await screen.findByTestId("cap-form-error")).toBeInTheDocument()
    expect(pushMock).not.toHaveBeenCalled()
  })
})
