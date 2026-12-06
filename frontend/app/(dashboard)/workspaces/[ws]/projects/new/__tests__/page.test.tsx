/**
 * New-project wizard terminal panel — R31.
 *
 * The wizard's SDK-Agent terminal branch must emit a *working* copy-paste
 * setup: the correct package (`@lupid/agentum-sdk`), an env-driven `init()`
 * boot (no fictional `Agentum` class / `new Agentum({...})`), and
 * `AGENTUM_API_KEY=<credential.api_key>` + `AGENTUM_AGENT_NAME=<agent.name>`
 * in the .env block. This drives the two-step flow against a mocked
 * create response and asserts the rendered panel.
 */
import { render, screen, fireEvent, act, waitFor } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import { Suspense, type ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type {
  AddonCatalogResponse,
  CreateProjectResponse,
} from "@/lib/types"

// ─── Mocks ──────────────────────────────────────────────────────────────────

const createProjectMock =
  vi.fn<(ws: string, body: unknown) => Promise<CreateProjectResponse>>()
const getCatalogMock = vi.fn<() => Promise<AddonCatalogResponse>>()

vi.mock("@/lib/api", () => ({
  api: {
    projects: {
      create: (ws: string, body: unknown) => createProjectMock(ws, body),
    },
    addons: {
      getCatalog: () => getCatalogMock(),
    },
  },
}))

const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
  usePathname: () => "/workspaces/ws_1/projects/new",
}))

// Issue #27: the wizard gates on `WorkspaceProjectCreate` at load. Default:
// the operator holds it; the gate tests below override this.
let effectiveActions: Set<string> | undefined = new Set(["WorkspaceProjectCreate"])
let effectiveActionsError = false
const effectiveActionsScopes: unknown[] = []
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: (scope: unknown) => {
    effectiveActionsScopes.push(scope)
    return {
      actions: effectiveActions,
      isLoading: effectiveActions === undefined && !effectiveActionsError,
      isError: effectiveActionsError,
      role: null,
    }
  },
}))

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { email: "op@example.com" } } }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

// The endpoint terminal embeds the enroll sheet inline; stub it (it has its
// own tests) so this file only asserts the wizard's composition.
vi.mock("@/components/enroll-device-sheet", () => ({
  EnrollDeviceSheet: () => <div data-testid="mock-inline-enroll-sheet" />,
}))

import NewProjectWizardPage from "../page"

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function makeCreateResponse(
  apiKey: string | null,
): CreateProjectResponse {
  return {
    project_id: "proj_123",
    workspace_id: "ws_1",
    tenant_id: "tenant_1",
    name: "Support Copilot",
    slug: "support-copilot",
    archetype: "custom",
    agent_id: "agent_123",
    created_at: "2026-06-10T00:00:00Z",
    updated_at: "2026-06-10T00:00:00Z",
    kind: "agent",
    addons: [],
    agent: {
      agent_id: "agent_123",
      name: "x",
      owner_email: "op@example.com",
      status: "active",
      trust_level: "low",
      framework: "langchain",
      purpose: "test",
      declared_tools: [],
      data_classes: [],
      version: 1,
      created_at: "2026-06-10T00:00:00Z",
      updated_at: "2026-06-10T00:00:00Z",
    },
    credential: {
      session_jwt: "jwt-bootstrap-token-value",
      public_key_pem: "-----BEGIN PUBLIC KEY-----",
      api_key: apiKey,
    },
  } as CreateProjectResponse
}

async function driveToTerminal(apiKey: string | null) {
  createProjectMock.mockResolvedValue(makeCreateResponse(apiKey))
  getCatalogMock.mockResolvedValue({ addons: [] } as AddonCatalogResponse)

  await act(async () => {
    render(
      <Suspense fallback={null}>
        <NewProjectWizardPage params={Promise.resolve({ ws: "ws_1" })} />
      </Suspense>,
      { wrapper },
    )
  })

  // Step 1 — what are you governing (SDK)
  await screen.findByTestId("wizard-step-1-panel")
  fireEvent.click(screen.getByTestId("wizard-kind-agent"))
  fireEvent.click(screen.getByTestId("wizard-step-1-next"))

  // Step 2 — name + purpose + framework, then Create. The Create button is
  // disabled until the add-on catalog settles.
  await screen.findByTestId("wizard-step-2-panel")
  fireEvent.change(screen.getByTestId("project-name-input"), {
    target: { value: "Support Copilot" },
  })
  fireEvent.change(screen.getByTestId("agent-purpose-input"), {
    target: { value: "Handles support tickets" },
  })
  fireEvent.change(screen.getByTestId("agent-framework-select"), {
    target: { value: "langchain" },
  })
  const create = screen.getByTestId("wizard-create-project") as HTMLButtonElement
  await waitFor(() => expect(create.disabled).toBe(false))
  fireEvent.click(create)

  await screen.findByTestId("wizard-step-credential-panel")
}

describe("New project wizard — SDK terminal panel (R31)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it("emits a working @lupid/agentum-sdk setup with the minted api_key", async () => {
    await driveToTerminal("ak_test")

    const installBlock = screen.getByTestId("wizard-install-block")
    expect(installBlock).toHaveTextContent("npm install @lupid/agentum-sdk")

    const envBlock = screen.getByTestId("wizard-env-block")
    // Masked by default — reveal to assert the real value renders.
    fireEvent.click(screen.getByTestId("wizard-env-reveal"))
    expect(envBlock).toHaveTextContent("AGENTUM_API_KEY=ak_test")
    expect(envBlock).toHaveTextContent("AGENTUM_AGENT_NAME=x")
    expect(envBlock).toHaveTextContent("AGENTUM_BASE_URL=")
    expect(envBlock.textContent).toContain("AGENTUM_PDP_PROXY_URL")
    // N4: never the hardcoded dev loopback — the SDK runs on the agent host.
    expect(envBlock.textContent ?? "").not.toContain("http://localhost:7071")
  })

  it("N4: AGENTUM_BASE_URL uses the public API URL (same source as the device install command)", async () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "https://api.example.test:7071/")
    try {
      await driveToTerminal("ak_test")
      const envBlock = screen.getByTestId("wizard-env-block")
      fireEvent.click(screen.getByTestId("wizard-env-reveal"))
      expect(envBlock).toHaveTextContent(
        "AGENTUM_BASE_URL=https://api.example.test:7071",
      )
      expect(envBlock.textContent ?? "").not.toContain("localhost:7071")
    } finally {
      vi.unstubAllEnvs()
    }

    const codeBlock = screen.getByTestId("wizard-code-block")
    expect(codeBlock).toHaveTextContent(
      'import { init } from "@lupid/agentum-sdk"',
    )
    expect(codeBlock).toHaveTextContent("await init({})")
  })

  it("never references the legacy @agentum/sdk package or Agentum class", async () => {
    await driveToTerminal("ak_test")
    fireEvent.click(screen.getByTestId("wizard-env-reveal"))
    fireEvent.click(screen.getByTestId("wizard-jwt-reveal"))

    const panel = screen.getByTestId("project-wizard")
    expect(panel.textContent ?? "").not.toContain("@agentum/sdk")
    expect(panel.textContent ?? "").not.toContain("new Agentum(")
  })

  it("masks the api_key by default and reveals it on click", async () => {
    await driveToTerminal("ak_secretvalue")

    const envBlock = screen.getByTestId("wizard-env-block")
    expect(envBlock.textContent ?? "").not.toContain("ak_secretvalue")
    expect(envBlock.textContent ?? "").toContain("ak_•")

    fireEvent.click(screen.getByTestId("wizard-env-reveal"))
    expect(envBlock).toHaveTextContent("AGENTUM_API_KEY=ak_secretvalue")
  })

  it("falls back to a Keys-tab note when no api_key was minted", async () => {
    await driveToTerminal(null)

    expect(screen.getByTestId("wizard-env-no-key-note")).toBeInTheDocument()
    // No reveal control when there's no secret key to mask.
    expect(screen.queryByTestId("wizard-env-reveal")).toBeNull()
  })
})

// ─── UX-50 (W5-T4): two-step wizard ─────────────────────────────────────────

async function renderWizard() {
  await act(async () => {
    render(
      <Suspense fallback={null}>
        <NewProjectWizardPage params={Promise.resolve({ ws: "ws_1" })} />
      </Suspense>,
      { wrapper },
    )
  })
  await screen.findByTestId("wizard-step-1-panel")
}

function catalogEntry(
  id: string,
  default_state: "mandatory" | "default_on" | "default_off",
): AddonCatalogResponse["addons"][number] {
  return {
    id,
    name: id,
    description: `${id} description`,
    kind: "observability",
    allowed_scopes: ["project"],
    default_state,
    requires: [],
    recommended_for_archetypes: [],
  } as unknown as AddonCatalogResponse["addons"][number]
}

describe("New project wizard — WorkspaceProjectCreate gate at load (issue #27)", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    effectiveActionsScopes.length = 0
    getCatalogMock.mockResolvedValue({ addons: [] } as AddonCatalogResponse)
  })
  afterEach(() => {
    effectiveActions = new Set(["WorkspaceProjectCreate"])
    effectiveActionsError = false
  })

  async function renderGate() {
    await act(async () => {
      render(
        <Suspense fallback={null}>
          <NewProjectWizardPage params={Promise.resolve({ ws: "ws_1" })} />
        </Suspense>,
        { wrapper },
      )
    })
  }

  it("checks the action at the workspace scope from the route", async () => {
    await renderGate()
    expect(effectiveActionsScopes).toContainEqual({ kind: "workspace", id: "ws_1" })
  })

  it("shows the access-denied panel, not the wizard, without WorkspaceProjectCreate", async () => {
    effectiveActions = new Set(["WorkspaceRead"])
    await renderGate()
    expect(await screen.findByTestId("access-denied-panel")).toBeInTheDocument()
    expect(screen.getByTestId("access-denied-reason")).toHaveTextContent(/creating projects/i)
    expect(screen.queryByTestId("project-wizard")).toBeNull()
    expect(screen.queryByTestId("wizard-step-1-panel")).toBeNull()
    expect(createProjectMock).not.toHaveBeenCalled()
  })

  it("an empty action set (403 on the lookup) is denied too", async () => {
    effectiveActions = new Set()
    await renderGate()
    expect(await screen.findByTestId("access-denied-panel")).toBeInTheDocument()
    expect(screen.queryByTestId("wizard-step-1-panel")).toBeNull()
  })

  it("renders nothing of the wizard while the actions are loading", async () => {
    effectiveActions = undefined
    await renderGate()
    expect(screen.getByTestId("new-project-gate-loading")).toBeInTheDocument()
    expect(screen.queryByTestId("wizard-step-1-panel")).toBeNull()
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
  })

  it("fails closed when the lookup errors (no wizard)", async () => {
    effectiveActions = undefined
    effectiveActionsError = true
    await renderGate()
    expect(screen.getByTestId("new-project-gate-error")).toBeInTheDocument()
    expect(screen.queryByTestId("wizard-step-1-panel")).toBeNull()
  })

  it("shows the wizard with WorkspaceProjectCreate", async () => {
    await renderGate()
    expect(await screen.findByTestId("wizard-step-1-panel")).toBeInTheDocument()
    expect(screen.queryByTestId("access-denied-panel")).toBeNull()
  })
})

describe("New project wizard — two steps (UX-50)", () => {
  beforeEach(() => {
    createProjectMock.mockReset()
    getCatalogMock.mockReset()
    getCatalogMock.mockResolvedValue({ addons: [] } as AddonCatalogResponse)
  })

  it("shows exactly two steps; step 1 asks what you're governing with one control", async () => {
    await renderWizard()

    const steps = screen.getByLabelText("Wizard steps").querySelectorAll("li")
    expect(steps).toHaveLength(2)
    expect(screen.getByLabelText("Wizard steps")).toHaveTextContent(
      "What are you governing?",
    )

    // Three cards with concrete examples; the duplicate pill toggle is gone.
    expect(screen.getByTestId("wizard-kind-endpoint-example")).toHaveTextContent(
      /Claude Code/,
    )
    expect(screen.getByTestId("wizard-kind-agent-example")).toHaveTextContent(
      /OpenAI or Anthropic/,
    )
    expect(screen.getByTestId("wizard-kind-infra-example")).toHaveTextContent(
      /cluster|Kubernetes/i,
    )
    expect(screen.queryByTestId("wizard-kind-toggle")).toBeNull()
    expect(screen.getByTestId("wizard-kind-lock-disclosure")).toHaveTextContent(
      "Can't be changed later",
    )

    // No jargon on the choice step.
    const text = screen.getByTestId("wizard-step-1-panel").textContent ?? ""
    for (const banned of ["PDP", "shield-proxy", "leash", "BYOL", "Agentum SDK"]) {
      expect(text).not.toContain(banned)
    }
    expect(text).toContain("Lupid SDK")

    // Next is gated on the choice.
    const next = screen.getByTestId("wizard-step-1-next") as HTMLButtonElement
    expect(next.disabled).toBe(true)
    fireEvent.click(screen.getByTestId("wizard-kind-endpoint"))
    expect(screen.getByTestId("wizard-kind-endpoint")).toHaveAttribute(
      "aria-checked",
      "true",
    )
    expect(next.disabled).toBe(false)
  })

  it("derives the agent name from the project name; editable under Advanced", async () => {
    createProjectMock.mockResolvedValue(makeCreateResponse("ak_x"))
    await renderWizard()
    fireEvent.click(screen.getByTestId("wizard-kind-agent"))
    fireEvent.click(screen.getByTestId("wizard-step-1-next"))

    fireEvent.change(screen.getByTestId("project-name-input"), {
      target: { value: "Support Copilot 2" },
    })
    // Agent name / slug are hidden until Advanced is opened.
    expect(screen.queryByTestId("agent-name-input")).toBeNull()
    fireEvent.click(screen.getByTestId("wizard-advanced-toggle"))
    const agentName = screen.getByTestId("agent-name-input") as HTMLInputElement
    expect(agentName.value).toBe("support-copilot-2")
    expect(
      (screen.getByTestId("project-slug-input") as HTMLInputElement).value,
    ).toBe("support-copilot-2")

    fireEvent.change(agentName, { target: { value: "copilot-bot" } })
    fireEvent.change(screen.getByTestId("agent-purpose-input"), {
      target: { value: "Answers tickets" },
    })
    fireEvent.change(screen.getByTestId("agent-framework-select"), {
      target: { value: "openai" },
    })
    const create = screen.getByTestId("wizard-create-project") as HTMLButtonElement
    await waitFor(() => expect(create.disabled).toBe(false))
    fireEvent.click(create)

    await waitFor(() => expect(createProjectMock).toHaveBeenCalledTimes(1))
    const body = createProjectMock.mock.calls[0][1] as Record<string, unknown>
    expect(body).toMatchObject({
      kind: "agent",
      name: "Support Copilot 2",
      slug: "support-copilot-2",
      archetype: "custom",
      agent: { name: "copilot-bot", purpose: "Answers tickets", framework: "openai" },
    })
  })

  it("endpoint: seeds required add-ons without opening Advanced and sends platform + tier", async () => {
    getCatalogMock.mockResolvedValue({
      addons: [
        catalogEntry("addon.audit.core", "mandatory"),
        catalogEntry("addon.optional", "default_off"),
      ],
    } as AddonCatalogResponse)
    createProjectMock.mockResolvedValue({
      ...makeCreateResponse(null),
      kind: "endpoint",
      enrol_token: {
        id: "tok_1",
        plaintext_key: "fleetkey",
        token: null,
        scope: "fleet",
        expires_at: "2026-06-11T00:00:00Z",
      },
    } as CreateProjectResponse)

    await renderWizard()
    fireEvent.click(screen.getByTestId("wizard-kind-endpoint"))
    fireEvent.click(screen.getByTestId("wizard-step-1-next"))
    fireEvent.change(screen.getByTestId("project-name-input"), {
      target: { value: "Eng Laptops" },
    })

    // Summary carries what used to be the Confirm step.
    expect(screen.getByTestId("wizard-confirm-kind")).toHaveTextContent("Endpoint")
    expect(screen.getByTestId("wizard-confirm-platforms")).toHaveTextContent("Linux")
    expect(screen.getByTestId("wizard-confirm-linux-tier")).toHaveAttribute(
      "data-tier",
      "auto",
    )
    await waitFor(() =>
      expect(screen.getByTestId("wizard-confirm-addons")).toHaveTextContent("1 on"),
    )

    fireEvent.click(screen.getByTestId("wizard-create-project"))
    await waitFor(() => expect(createProjectMock).toHaveBeenCalledTimes(1))
    const body = createProjectMock.mock.calls[0][1] as Record<string, unknown>
    expect(body).toMatchObject({
      kind: "endpoint",
      slug: "eng-laptops",
      target_platforms: ["linux"],
      linux_tier_preference: "auto",
      initial_addons: ["addon.audit.core"],
      agent: { name: "eng-laptops" },
    })
    expect(body).not.toHaveProperty("archetype")

    // Terminal: the one install command is shown; the second (single-use)
    // mint UI is behind a disclosure — one token visible by default.
    await screen.findByTestId("wizard-step-enroll-panel")
    expect(screen.getByTestId("engine-install-card")).toBeInTheDocument()
    expect(screen.queryByTestId("mock-inline-enroll-sheet")).toBeNull()
    fireEvent.click(screen.getByTestId("wizard-single-enroll-toggle"))
    expect(screen.getByTestId("mock-inline-enroll-sheet")).toBeInTheDocument()
  })

  it("an agent-name conflict opens Advanced and explains the fix", async () => {
    createProjectMock.mockRejectedValue(
      new Error("an agent with that name already exists: eng-laptops"),
    )
    await renderWizard()
    fireEvent.click(screen.getByTestId("wizard-kind-endpoint"))
    fireEvent.click(screen.getByTestId("wizard-step-1-next"))
    fireEvent.change(screen.getByTestId("project-name-input"), {
      target: { value: "Eng Laptops" },
    })
    const create = screen.getByTestId("wizard-create-project") as HTMLButtonElement
    await waitFor(() => expect(create.disabled).toBe(false))
    expect(screen.queryByTestId("wizard-advanced-panel")).toBeNull()
    fireEvent.click(create)

    expect(await screen.findByTestId("wizard-submit-error")).toHaveTextContent(
      "Change the agent name under Advanced",
    )
    expect(screen.getByTestId("wizard-advanced-panel")).toBeInTheDocument()
    expect(screen.getByTestId("endpoint-display-input")).toBeInTheDocument()
  })
})
