"use client"

/**
 * Atomic create-project wizard (one POST).
 *
 * UX-50 / W5-T4 — two visible steps:
 *   1. What are you governing? — three cards (Endpoint · SDK · Infra) with
 *      concrete examples. This is the irreversible choice (`kind`), so it
 *      comes first, with a "can't be changed later" note. Once submitted, the
 *      backend stamps `kind_locked_at` and rejects cross-mode operations with
 *      `project_kind_mismatch`.
 *   2. Name — project name (+ purpose / framework for SDK and Infra), a
 *      summary and Create. Everything else lives under "Advanced": the URL
 *      slug, the agent name (derived from the project name), the endpoint
 *      platforms + Linux tier, and the starting add-ons (Quick-start bundle
 *      = archetype, plus individual toggles). Mandatory and default-on
 *      add-ons are seeded from `addons.getCatalog(kind)` as soon as the kind
 *      is picked, whether or not Advanced is opened.
 *
 * Create sends ONE `POST /workspaces/{ws}/projects` including `kind`. The
 * terminal panel forks on `created.kind`:
 *   - "agent"    → bootstrap credential + install snippet
 *   - "endpoint" → the one install command (+ an optional single-machine
 *                  command behind a disclosure)
 *   - "infra"    → engine install snippet
 */

import Link from "next/link"
import { use, useEffect, useMemo, useState } from "react"
import { useRouter } from "next/navigation"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { ChevronDown, ChevronRight, FolderPlus, Lock } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { publicApiUrl } from "@/lib/public-api-url"
import { WizardStepper } from "@/components/onboarding/wizard-stepper"
import { EnrollDeviceSheet } from "@/components/enroll-device-sheet"
import { EngineInstallCard } from "@/components/endpoint/engine-install-card"
import { PageHeader } from "@/components/page-header"
import { AccessDeniedPanel } from "@/components/access-denied-panel"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Skeleton } from "@/components/ui/skeleton"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { PLANE_ICONS } from "@/lib/entity-icons"
import type {
  AddonCatalogEntry,
  Archetype,
  CreateProjectRequest,
  CreateProjectResponse,
  LinuxTierPreference,
  ProjectKind,
  TargetPlatform,
} from "@/lib/types"

interface ArchetypeOption {
  id: Archetype
  label: string
  description: string
}

// Z60 — Archetype descriptions describe ONLY which add-ons the preset
// toggles on at creation. Archetype is a one-time creation-step preset
// bundle with NO runtime effect (per D11). Do not reintroduce verbs like
// "enforces", "gates", "drives policy", "applies enforcement", or
// "controls bundling" here — those imply ongoing operational behaviour
// the field doesn't have. Operators can change any add-on after creation
// from the project's Add-ons page.
const ARCHETYPES: ArchetypeOption[] = [
  {
    id: "internal_copilot",
    label: "Internal Copilot",
    description:
      "Preset bundle of add-ons tuned for internal-facing agents (PII masking, audit, Slack). Change any add-on after creation.",
  },
  {
    id: "proprietary_orchestrator",
    label: "Proprietary Orchestrator",
    description:
      "Preset bundle of add-ons tuned for multi-step production workflows (HITL, audit, webhook sinks). Change any add-on after creation.",
  },
  {
    id: "permission_aware_graph",
    label: "Permission-Aware Graph",
    description:
      "Preset bundle of add-ons tuned for per-user permission graphs (PII masking, audit, identity-aware integrations). Change any add-on after creation.",
  },
  {
    id: "oss_multi_user_chat",
    label: "OSS Multi-User Chat",
    description:
      "For open-source multi-user chat agents (e.g. LobeChat). No preset add-ons yet — pick PII masking + audit here, or add them later from the project's Add-ons page.",
  },
  {
    id: "custom",
    label: "Custom",
    description:
      "No preset add-ons. Pick everything manually here, or add them later from the project's Add-ons page.",
  },
]

const FRAMEWORK_OPTIONS = [
  { value: "", label: "Select a framework *" },
  { value: "langchain", label: "LangChain" },
  { value: "llamaindex", label: "LlamaIndex" },
  { value: "vercel-ai-sdk", label: "Vercel AI SDK" },
  { value: "anthropic", label: "Anthropic SDK" },
  { value: "openai", label: "OpenAI SDK" },
  { value: "custom", label: "Custom / Other" },
]

/**
 * Step 1 cards (UX-50). Plain language with concrete examples; no internal
 * names (PDP, shield-proxy, leash, BYOL). Order: Endpoint, SDK, Infra.
 */
const KIND_OPTIONS: Array<{
  id: ProjectKind
  label: string
  tagline: string
  example: string
  bullets: string[]
  Icon: React.ComponentType<{ className?: string }>
}> = [
  {
    id: "endpoint",
    label: "Endpoint",
    tagline: "AI tools on laptops and VMs",
    example: "Claude Code, Cursor or Codex CLI on your team's machines.",
    bullets: [
      "Install a small app on each machine. No code changes.",
      "Watches AI and MCP traffic from every tool on it.",
      "Approvals and activity show up in this console.",
    ],
    Icon: PLANE_ICONS.endpoint,
  },
  {
    id: "agent",
    label: "SDK",
    tagline: "Your own app",
    example: "Your app or agent calls OpenAI or Anthropic.",
    bullets: [
      "Add the Lupid SDK to your code in a few lines.",
      "Checks every model and tool call against your policies.",
      "Approvals and activity show up in this console.",
    ],
    Icon: PLANE_ICONS.sdk,
  },
  {
    id: "infra",
    label: "Infra",
    tagline: "Agents on your cluster",
    example: "Agents running on Kubernetes or internal servers.",
    bullets: [
      "Install the Lupid engine on your cluster or hosts.",
      "Applies the same policies as SDK projects.",
      "Approvals and activity show up in this console.",
    ],
    Icon: PLANE_ICONS.infra,
  },
]

const KIND_LABEL: Record<ProjectKind, string> = {
  endpoint: "Endpoint",
  agent: "SDK",
  infra: "Infra",
}

/**
 * Endpoint target-platform options.
 *
 * v1 only ships Linux daemons; the backend handler at
 * `crates/agentum-api/src/routes/projects.rs::validate_create_project_invariants`
 * returns 422 `endpoint_platform_unsupported` for `macos` / `windows`. The
 * disabled tiles below preserve a visible roadmap signal without letting
 * the operator submit an unsupported target.
 */
const PLATFORM_OPTIONS: Array<{
  id: TargetPlatform
  label: string
  description: string
  available: boolean
}> = [
  {
    id: "linux",
    label: "Linux",
    description:
      "Available today. One install command per machine.",
    available: true,
  },
  {
    id: "macos",
    label: "macOS",
    description:
      "Coming soon.",
    available: false,
  },
  {
    id: "windows",
    label: "Windows",
    description:
      "Coming soon.",
    available: false,
  },
]

/**
 * Linux tier preference options. Semantics match the Rust doc-comment on
 * `LinuxTierPreference` (`crates/agentum-core/src/models/project.rs`).
 */
const LINUX_TIER_OPTIONS: Array<{
  id: LinuxTierPreference
  label: string
  description: string
}> = [
  {
    id: "auto",
    label: "Auto-detect (recommended)",
    description:
      "Each machine uses the strongest method it supports.",
  },
  {
    id: "ebpf",
    label: "Kernel-level (eBPF) preferred",
    description:
      "Use kernel-level capture where possible. Machines that can't support it only record activity.",
  },
  {
    id: "iptables",
    label: "Firewall rules (iptables) only",
    description:
      "Use the same firewall-based method on every machine, for a uniform setup.",
  },
]

const SLUG_REGEX = /^[a-z][a-z0-9-]{1,63}$/
const NAME_REGEX = /^[A-Za-z][A-Za-z0-9 _-]{1,63}$/
const AGENT_NAME_REGEX = /^[a-z][a-z0-9-]{1,63}$/

function deriveSlug(name: string): string {
  return name
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-\s]+/g, "")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .slice(0, 64)
}

/**
 * The agent name derived from the project name (UX-50): lowercased, with
 * AGENT_NAME_REGEX applied — only `[a-z0-9-]`, starting with a letter, no
 * trailing hyphen. Editable under "Advanced".
 */
function deriveAgentName(projectName: string): string {
  return deriveSlug(projectName)
    .replace(/^[^a-z]+/, "")
    .replace(/-+$/, "")
}

type WizardStep = 1 | 2

/**
 * Issue #27: gate the wizard on `WorkspaceProjectCreate` at load, so an
 * operator without it (e.g. a Viewer) sees the access-denied panel instead of
 * filling in the whole wizard and only hitting the 403 on submit. Fails
 * CLOSED: nothing of the wizard renders until the effective actions resolve,
 * and a failed lookup never falls through to the wizard. The create POST's
 * `require_action(WorkspaceProjectCreate)` stays authoritative.
 */
export default function NewProjectWizardPage({
  params,
}: {
  params: Promise<{ ws: string }>
}) {
  const { ws } = use(params)
  const { actions, isError } = useEffectiveActions({ kind: "workspace", id: ws })

  if (actions === undefined) {
    if (isError) {
      return (
        <Alert data-testid="new-project-gate-error" className="mx-auto max-w-lg">
          <AlertTitle>Couldn&apos;t check your permissions</AlertTitle>
          <AlertDescription>
            We couldn&apos;t check whether you can create projects in this
            workspace. Reload the page to try again.
          </AlertDescription>
        </Alert>
      )
    }
    return (
      <Skeleton
        data-testid="new-project-gate-loading"
        aria-busy="true"
        aria-label="Checking your permissions"
        className="mx-auto h-48 max-w-3xl"
      />
    )
  }

  if (!actions.has("WorkspaceProjectCreate")) {
    return (
      <AccessDeniedPanel
        required="WorkspaceProjectCreate"
        reason="Your role in this workspace does not allow creating projects."
      />
    )
  }

  return <NewProjectWizard ws={ws} />
}

function NewProjectWizard({ ws }: { ws: string }) {
  const router = useRouter()
  const queryClient = useQueryClient()
  const { data: session } = useSession()
  const operatorEmail = session?.user?.email ?? ""

  const [currentStep, setCurrentStep] = useState<WizardStep>(1)
  // "Advanced" disclosure on step 2 (slug, agent name, platforms, Linux
  // tier, starting add-ons). Auto-opens when a field inside it is invalid.
  const [advancedOpen, setAdvancedOpen] = useState(false)

  // Step 1 — what are you governing (irreversible)
  const [kind, setKind] = useState<ProjectKind | null>(null)

  // Step 2 — name (+ Advanced)
  const [name, setName] = useState("")
  const [slug, setSlug] = useState("")
  const [slugTouched, setSlugTouched] = useState(false)
  const [archetype, setArchetype] = useState<Archetype | null>(null)

  // Identity (forks on kind)
  // SDK branch
  const [agentName, setAgentName] = useState("")
  const [agentNameTouched, setAgentNameTouched] = useState(false)
  const [purpose, setPurpose] = useState("")
  const [framework, setFramework] = useState("")
  // Endpoint branch
  const [endpointDisplayName, setEndpointDisplayName] = useState("")
  const [endpointDisplayNameTouched, setEndpointDisplayNameTouched] =
    useState(false)
  // Target platforms + Linux tier. Linux is the only v1 shipping target
  // (macOS / Windows return 422 `endpoint_platform_unsupported` at the
  // backend) so Linux is selected by default. `auto` is the safe default
  // for `linux_tier_preference` per the Rust doc-comment.
  const [endpointPlatforms, setEndpointPlatforms] = useState<
    Set<TargetPlatform>
  >(() => new Set<TargetPlatform>(["linux"]))
  const [endpointLinuxTier, setEndpointLinuxTier] =
    useState<LinuxTierPreference>("auto")

  // Starting add-ons (under Advanced)
  const [enabledAddons, setEnabledAddons] = useState<Set<string>>(new Set())
  // Tracks the seed-key we've already run the baseline (mandatory +
  // default_on) seed for. A string `__base__:<kind>`; formerly held the
  // archetype id under the old forced-archetype gate.
  const [seededForArchetype, setSeededForArchetype] = useState<string | null>(
    null,
  )

  // Terminal — credential / enrol panel (set after a successful create)
  const [created, setCreated] = useState<CreateProjectResponse | null>(null)
  // Which copy-block (keyed by id) most recently fired its clipboard copy.
  const [copiedBlock, setCopiedBlock] = useState<string | null>(null)
  // Secrets are masked by default; clicking "Reveal" un-masks per block.
  const [revealedSecrets, setRevealedSecrets] = useState<Set<string>>(
    () => new Set<string>(),
  )

  const [submitError, setSubmitError] = useState<string | null>(null)
  // Endpoint terminal: the optional single-machine mint UI (UX-50).
  const [inlineEnrollOpen, setInlineEnrollOpen] = useState(false)

  const effectiveSlug = (slugTouched ? slug : deriveSlug(name)).trim()
  // UX-50: the agent name is derived from the project name (lowercased,
  // AGENT_NAME_REGEX applied) until the operator overrides it under
  // Advanced. The same default applies to every kind.
  const defaultAgentName = deriveAgentName(name)
  const effectiveAgentName = agentNameTouched ? agentName : defaultAgentName
  const defaultEndpointDisplayName = defaultAgentName
  const effectiveEndpointDisplayName = endpointDisplayNameTouched
    ? endpointDisplayName
    : defaultEndpointDisplayName

  const nameError =
    name.length > 0 && !NAME_REGEX.test(name)
      ? "Letters, numbers, spaces, _ and - only. Must start with a letter."
      : null
  const slugError =
    effectiveSlug.length > 0 && !SLUG_REGEX.test(effectiveSlug)
      ? "Lowercase letters, numbers, and hyphens. Must start with a letter."
      : null
  const agentNameError =
    effectiveAgentName.length > 0 && !AGENT_NAME_REGEX.test(effectiveAgentName)
      ? "Lowercase letters, numbers, and hyphens. Must start with a letter."
      : null
  const endpointDisplayNameError =
    effectiveEndpointDisplayName.length > 0 &&
    !AGENT_NAME_REGEX.test(effectiveEndpointDisplayName)
      ? "Lowercase letters, numbers, and hyphens. Must start with a letter."
      : null

  // Archetype is an optional preset bundle picker under Advanced → Starting
  // add-ons, where the operator can see exactly which addons it toggles on.
  // Endpoint projects don't have archetypes at all — the backend rejects
  // them — so an endpoint operator never sees an archetype tile.
  const nameValid =
    name.trim().length > 0 &&
    nameError === null &&
    effectiveSlug.length > 0 &&
    slugError === null

  const kindValid = kind !== null

  const sdkAgentFieldsValid =
    effectiveAgentName.trim().length > 0 &&
    agentNameError === null &&
    purpose.trim().length > 0 &&
    framework.length > 0

  // The endpoint branch additionally requires:
  //  - at least one platform selected (backend rejects empty
  //    `target_platforms` with `target_platforms_must_be_non_empty`)
  //  - Linux tier when Linux ∈ platforms (always true at v1 since the
  //    other tiles are disabled, but the conditional matches the backend
  //    contract `linux_tier_preference_required`)
  const endpointFieldsValid =
    effectiveEndpointDisplayName.trim().length > 0 &&
    endpointDisplayNameError === null &&
    endpointPlatforms.size > 0 &&
    (!endpointPlatforms.has("linux") || endpointLinuxTier !== undefined)

  // Infra behaves like Agent for this slice (W3-S1): it mints an agent
  // principal from the same identity fields (name / purpose / framework),
  // so it reuses the SDK-agent validation gate.
  const identityValid =
    kind === "agent" || kind === "infra"
      ? sdkAgentFieldsValid
      : kind === "endpoint"
        ? endpointFieldsValid
        : false

  // The catalog query is kind-aware. The key includes `kind ?? "any"` so the
  // cache partitions per-mode; switching kind refetches against the
  // kind-filtered backend route. It fires as soon as a kind is picked so the
  // mandatory + default-on add-ons are seeded even if Advanced stays
  // closed; the archetype preset (if picked) just toggles a curated subset
  // on.
  const catalog = useQuery({
    queryKey: ["addons", "catalog", kind ?? "any"],
    queryFn: () => api.addons.getCatalog(kind ?? undefined),
    enabled: kind !== null,
    staleTime: 5 * 60 * 1000,
  })

  // The list of addons rendered under Advanced. Always the full kind-filtered
  // catalog so the operator can pick anything; presets are additive.
  const recommendedEntries: AddonCatalogEntry[] = useMemo(() => {
    if (!catalog.data || !kind) return []
    return catalog.data.addons.filter(
      (a) =>
        // Defensive client-side guard. The backend's `?kind=` filter is the
        // source of truth; this layer just prevents a stale cached catalog
        // entry (queried with no `kind` from a different page) from surfacing
        // an illegal toggle.
        a.allowed_kinds === undefined ||
        a.allowed_kinds.length === 0 ||
        a.allowed_kinds.includes(kind),
    )
  }, [catalog.data, kind])

  // The subset that a given archetype preset would recommend. Used by the
  // Quick-start bundle row to show what each preset toggles on.
  const bundleEntries = useMemo(() => {
    if (!archetype) return []
    return recommendedEntries.filter((a) =>
      a.recommended_for_archetypes.includes(archetype),
    )
  }, [recommendedEntries, archetype])

  // Seed the enabled-addons set with mandatory + default_on whenever the
  // catalog data loads. Mandatory addons are locked on (toggle disabled);
  // default_on are recommended baselines that the operator can turn off.
  // This runs once per (catalog, kind) pair, identified by
  // `seededForArchetype` (kept name for back-compat; tracks any seed pass).
  useEffect(() => {
    if (!catalog.data || !kind) return
    const seedKey = `__base__:${kind}`
    if (seededForArchetype === seedKey) return
    setEnabledAddons((prev) => {
      const next = new Set(prev)
      for (const entry of recommendedEntries) {
        if (
          entry.default_state === "mandatory" ||
          entry.default_state === "default_on"
        ) {
          next.add(entry.id)
        }
      }
      return next
    })
    setSeededForArchetype(seedKey)
  }, [catalog.data, kind, recommendedEntries, seededForArchetype])

  // Apply a preset bundle: set archetype + additively toggle on the
  // bundle's recommended addons. Doesn't remove anything the operator
  // already enabled. Picking a preset again is a no-op (idempotent).
  const applyBundle = (id: Archetype) => {
    setArchetype(id)
    setEnabledAddons((prev) => {
      const next = new Set(prev)
      for (const entry of recommendedEntries) {
        if (entry.recommended_for_archetypes.includes(id)) {
          next.add(entry.id)
        }
      }
      return next
    })
  }

  const clearBundle = () => {
    setArchetype(null)
  }

  const toggleAddon = (entry: AddonCatalogEntry) => {
    if (entry.default_state === "mandatory") return // locked on
    setEnabledAddons((prev) => {
      const next = new Set(prev)
      if (next.has(entry.id)) next.delete(entry.id)
      else next.add(entry.id)
      return next
    })
  }

  const goToStep = (step: WizardStep) => {
    setCurrentStep(step)
  }

  // Picking a different kind resets the kind-specific add-on state: the
  // catalog is kind-filtered, so toggles (and a preset) picked for one kind
  // must not leak into another kind's create body.
  const selectKind = (next: ProjectKind) => {
    if (next === kind) return
    setKind(next)
    setArchetype(null)
    setEnabledAddons(new Set())
    setSeededForArchetype(null)
    setSubmitError(null)
  }

  // Fields inside Advanced that block Create. When any is set, Advanced is
  // forced open so the operator can see what to fix.
  const advancedError =
    slugError !== null ||
    ((kind === "agent" || kind === "infra") && agentNameError !== null) ||
    (kind === "endpoint" &&
      (endpointDisplayNameError !== null || endpointPlatforms.size === 0))
  const [conflictField, setConflictField] = useState<"slug" | "agent" | null>(
    null,
  )
  const showAdvanced = advancedOpen || advancedError || conflictField !== null

  const createMutation = useMutation({
    mutationFn: () => {
      // Archetype is an optional preset bundle, not a required field. It
      // only travels in the agent-mode POST body when the operator picked a
      // Quick-start bundle under Advanced.
      if (!kind) throw new Error("Governance mode is required.")
      // Endpoint projects still need an `agent` payload to satisfy the 1:1
      // project↔agent contract. The endpoint default Cedar template ignores
      // every field except `agent_id`, so we send inert sentinel values.
      const agentPayload =
        kind === "agent" || kind === "infra"
          ? {
              name: effectiveAgentName.trim(),
              purpose: purpose.trim(),
              framework,
              declared_tools: [],
              data_classes: [],
            }
          : {
              name: effectiveEndpointDisplayName.trim(),
              purpose: "endpoint-mode device principal",
              framework: "endpoint",
              declared_tools: [],
              data_classes: [],
            }
      // Kind-conditional create body. The discriminated union in
      // `CreateProjectRequest` makes a missing `target_platforms` on the
      // endpoint branch (or a stray `archetype`) a compile-time error, so
      // the wire shape can no longer drift back to the all-fields-
      // unconditional payload that the earlier regression exposed (400
      // `archetype_not_allowed_for_endpoint_kind`).
      const baseBody = {
        name: name.trim(),
        slug: effectiveSlug,
        agent: agentPayload,
        initial_addons: Array.from(enabledAddons),
      }
      // The backend still requires `archetype` on agent kind
      // (`archetype_required_for_agent_kind`). When the operator skipped
      // the Quick-start bundle row, fall back to `"custom"` —
      // the canonical "no preset recommendations" archetype on both
      // sides. Endpoint defaults to Custom server-side regardless, so
      // we don't send it on that branch.
      // Infra shares the Agent create shape (archetype required, no endpoint
      // fields) per the W3-S1 backend validator, so it takes the same branch
      // with `kind: "infra"`.
      const body: CreateProjectRequest =
        kind === "agent"
          ? { ...baseBody, kind: "agent", archetype: archetype ?? "custom" }
          : kind === "infra"
            ? { ...baseBody, kind: "infra", archetype: archetype ?? "custom" }
            : {
                ...baseBody,
                kind: "endpoint",
                target_platforms: Array.from(endpointPlatforms),
                ...(endpointPlatforms.has("linux")
                  ? { linux_tier_preference: endpointLinuxTier }
                  : {}),
              }
      return api.projects.create(ws, body)
    },
    onSuccess: (resp) => {
      setCreated(resp)
      // The project list + workspace switcher both read keys the onboarding
      // banner inference depends on; invalidate so project home (and any
      // navigation chrome) reflects the new project immediately.
      queryClient.invalidateQueries({ queryKey: ["projects", ws, "list"] })
      queryClient.invalidateQueries({
        queryKey: ["workspaces", "list", "switcher"],
      })
    },
    onError: (err: unknown) => {
      const raw =
        err instanceof Error ? err.message : "Failed to create project."
      // Typed-sentinel surfacing. The backend emits literal strings inside
      // the JSON error body; `lib/api.ts:662-666` extracts
      // `body.error ?? body.message` so the string travels through here.
      if (raw.includes("project_kind_mismatch")) {
        setSubmitError(
          "The project kind was rejected. Refresh the page and pick it again, or contact support if it keeps happening.",
        )
        return
      }
      if (raw.includes("addon_kind_mismatch")) {
        setSubmitError(
          "One of the selected add-ons isn't available for this kind of project. Open Advanced and turn it off.",
        )
        return
      }
      // Name collisions: point at the field under Advanced that fixes it.
      if (raw.includes("an agent with that name already exists")) {
        setConflictField("agent")
        setSubmitError(
          `An agent named "${effectiveAgentName.trim() || effectiveEndpointDisplayName.trim()}" already exists. Change the agent name under Advanced.`,
        )
        return
      }
      if (raw.includes("already in use in this workspace")) {
        setConflictField("slug")
        setSubmitError(
          `A project with the URL slug "${effectiveSlug}" already exists in this workspace. Change the slug under Advanced.`,
        )
        return
      }
      // `require_action(WorkspaceProjectCreate)` is enforced on the create
      // POST. Surface a friendlier message on 403 so the operator knows to
      // escalate.
      if (raw.includes("403") || raw.toLowerCase().includes("forbidden")) {
        setSubmitError(
          "You don't have permission to create projects in this workspace. Ask a workspace admin to grant you the operator role, then retry.",
        )
        return
      }
      setSubmitError(raw)
    },
  })

  const canCreate =
    nameValid &&
    kindValid &&
    identityValid &&
    !catalog.isLoading &&
    !catalog.isError &&
    !createMutation.isPending

  const handleCreate = () => {
    if (!nameValid || !kindValid || !identityValid) return
    setSubmitError(null)
    setConflictField(null)
    createMutation.mutate()
  }

  // Copy an arbitrary string to the clipboard and flash a per-block
  // "Copied" affordance. Never logs the value (secrets travel through here).
  const copyToClipboard = async (blockId: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedBlock(blockId)
    } catch {
      setCopiedBlock(null)
    }
  }

  const toggleReveal = (blockId: string) => {
    setRevealedSecrets((prev) => {
      const next = new Set(prev)
      if (next.has(blockId)) next.delete(blockId)
      else next.add(blockId)
      return next
    })
  }

  // ── Terminal panel — forks on `created.kind` ──────────────────────────
  // The kind field is technically optional on read (typed that way to limit
  // the blast radius across test fixtures), so we narrow defensively:
  // anything other than the literal `"endpoint"` falls through to the
  // SDK-credential render.
  if (created) {
    const createdKind: ProjectKind = created.kind ?? "agent"

    if (createdKind === "infra") {
      // Infra terminal — placeholder cluster-install snippet. The real fleet
      // install flow (signed EngineConfig / enrol token) lands with W3-S3;
      // for this slice we surface a copy-paste `lupid engine install` +
      // Helm/kubectl placeholder so the operator has a next step.
      const apiKeyValue =
        created.credential.api_key ?? "<mint an agent key on the Keys tab>"
      const infraInstallBlock = [
        `# Cluster-wide install isn't available yet.`,
        `# To govern a Linux host today, create an endpoint project in this`,
        `# workspace. It gives you an enrolment token and the one-line installer:`,
        `#   curl -fsSL <central>/engine/install.sh | sudo sh -s -- --token '<enrolment token>'`,
        ``,
        `# This project's API key (project ${created.project_id}):`,
        `AGENTUM_API_KEY=${apiKeyValue}`,
      ].join("\n")
      const infoRevealed = revealedSecrets.has("infra-install")
      const infraInstallDisplay = infoRevealed
        ? infraInstallBlock
        : infraInstallBlock.replaceAll(apiKeyValue, "ak_••••••••••••••••")

      return (
        <div
          className="max-w-3xl flex flex-col gap-6"
          data-testid="project-wizard"
        >
          <header className="flex flex-col gap-1">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">
              Project created — install the engine
            </h1>
            <p className="text-body text-muted-foreground">
              The infra project is live. Cluster-wide install isn&apos;t available
              yet; the steps below show how to start governing hosts today.
            </p>
          </header>

          <section
            className="flex flex-col gap-5"
            data-testid="wizard-step-infra-install-panel"
          >
            <div
              className="rounded-md border border-sky-400/40 bg-sky-50 dark:bg-sky-950/30 px-3 py-2.5 text-body text-fg-secondary"
              role="status"
            >
              <span className="font-medium">Kind locked.</span> This is an
              Infra project. Every engine that enrolls here follows the same
              policies as your SDK projects.
            </div>

            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-body">
              <dt className="text-meta font-mono text-fg-tertiary">
                Project ID
              </dt>
              <dd className="font-mono text-fg-secondary">
                {created.project_id}
              </dd>
              <dt className="text-meta font-mono text-fg-tertiary">
                Mode
              </dt>
              <dd className="font-mono text-fg-secondary">
                infra
              </dd>
              <dt className="text-meta font-mono text-fg-tertiary">
                Cluster name
              </dt>
              <dd className="text-foreground">{created.agent.name}</dd>
            </dl>

            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-meta font-mono text-fg-tertiary">
                  Install the engine
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => toggleReveal("infra-install")}
                    data-testid="wizard-infra-install-reveal"
                    className="text-meta text-muted-foreground hover:text-foreground underline-offset-2 hover:underline transition-colors"
                  >
                    {infoRevealed ? "Hide key" : "Reveal key"}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      copyToClipboard("infra-install", infraInstallBlock)
                    }
                    data-testid="wizard-infra-install-copy"
                    className="inline-flex h-7 shrink-0 items-center rounded-md border border-border px-2.5 text-meta font-medium text-foreground hover:bg-accent/40 transition-colors"
                  >
                    {copiedBlock === "infra-install" ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>
              <pre
                data-testid="wizard-infra-install-block"
                className="overflow-x-auto rounded-md border border-border bg-muted/20 px-3 py-2.5 font-mono text-meta text-fg-secondary"
              >
                {infraInstallDisplay}
              </pre>
              <p className="text-meta text-muted-foreground">
                Preview snippet — signed enrollment is coming. Until then, the
                engine signs in with the agent key above.
              </p>
            </div>

            <div className="flex items-center justify-end">
              <button
                type="button"
                onClick={() =>
                  router.push(
                    `/workspaces/${ws}/projects/${created.project_id}`,
                  )
                }
                data-testid="wizard-go-to-project"
                className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-body font-medium text-primary-foreground hover:bg-primary/90 transition-colors"
              >
                Go to project →
              </button>
            </div>
          </section>
        </div>
      )
    }

    if (createdKind === "endpoint") {
      // UX-50: when the create already returned a fleet command
      // (EngineInstallCard), the second mint UI sits behind a disclosure so
      // only ONE token is visible by default.
      const inlineEnroll = (
        <EnrollDeviceSheet
          mode="inline"
          open={true}
          onOpenChange={() => {}}
          projectId={created.project_id}
          workspaceId={ws}
          onDeviceEnrolled={() =>
            router.push(`/workspaces/${ws}/projects/${created.project_id}`)
          }
        />
      )
      return (
        <div
          className="max-w-3xl flex flex-col gap-6"
          data-testid="project-wizard"
        >
          <header className="flex flex-col gap-1">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">
              Project created — enroll your first device
            </h1>
            <p className="text-body text-muted-foreground">
              The project is live. Run the install command below on each
              machine you want to govern, or enroll devices later from the
              Devices page.
            </p>
          </header>

          <section
            className="flex flex-col gap-5"
            data-testid="wizard-step-enroll-panel"
          >
            <div
              className="rounded-md border border-sky-400/40 bg-sky-50 dark:bg-sky-950/30 px-3 py-2.5 text-body text-fg-secondary"
              role="status"
            >
              <span className="font-medium">Kind locked.</span> This is an
              Endpoint project and that can&apos;t be changed. Every device
              that enrolls here follows this project&apos;s policies.
            </div>

            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-body">
              <dt className="text-meta font-mono text-fg-tertiary">
                Project ID
              </dt>
              <dd className="font-mono text-fg-secondary">
                {created.project_id}
              </dd>
              <dt className="text-meta font-mono text-fg-tertiary">
                Mode
              </dt>
              <dd className="font-mono text-fg-secondary">
                endpoint
              </dd>
              <dt className="text-meta font-mono text-fg-tertiary">
                Display name
              </dt>
              <dd className="text-foreground">{created.agent.name}</dd>
            </dl>

            {/* R10 (issue #10): the ONE install command, from the fleet
                enrol token central minted with the project. The inline
                mint UI below stays for single-device / custom tokens. */}
            {created.enrol_token && (
              <EngineInstallCard enrolToken={created.enrol_token} />
            )}

            {/* WS-MC-FE-07: inline fleet/single mint UI. Operator picks
                scope, mints a project-scoped enrol token via WS-MC-10's
                `/launcher/enrol-token`, and copies the install command —
                without navigating away from the wizard. */}
            {created.enrol_token ? (
              <div className="flex flex-col gap-3">
                <button
                  type="button"
                  onClick={() => setInlineEnrollOpen((v) => !v)}
                  aria-expanded={inlineEnrollOpen}
                  data-testid="wizard-single-enroll-toggle"
                  className="inline-flex items-center gap-1 self-start text-body font-medium text-fg-secondary hover:text-foreground transition-colors"
                >
                  {inlineEnrollOpen ? (
                    <ChevronDown className="size-4" aria-hidden />
                  ) : (
                    <ChevronRight className="size-4" aria-hidden />
                  )}
                  Need a single-use command for one machine?
                </button>
                {inlineEnrollOpen && inlineEnroll}
              </div>
            ) : (
              inlineEnroll
            )}

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  router.push(
                    `/workspaces/${ws}/projects/${created.project_id}`,
                  )
                }
                data-testid="wizard-skip-enrol"
                className="inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
              >
                Skip — enroll later
              </button>
              <Link
                href={`/workspaces/${ws}/projects/${created.project_id}/devices`}
                data-testid="wizard-enroll-device-link"
                className="inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
              >
                Open Devices →
              </Link>
            </div>
          </section>
        </div>
      )
    }

    // SDK-Agent terminal branch.
    //
    // The developer copy-pastes a *working* setup: the correct package
    // (`@lupid/agentum-sdk`), the env-driven `init()` boot (no fictional
    // `Agentum` class), and an `AGENTUM_API_KEY` (the R30 `ak_…` agent
    // key) as the primary credential. `session_jwt` is shown but labelled
    // as the one-time bootstrap token. When the backend didn't mint an
    // `api_key` (pre-R30), we fall back to a "mint a key on the Keys tab"
    // note + link.
    const apiKey = created.credential.api_key ?? null
    const apiKeyValue = apiKey ?? "<mint an agent key on the Keys tab>"
    const agentNameValue = created.agent.name

    const installBlock = `npm install @lupid/agentum-sdk`

    const envBlock = [
      // N4: the SDK calls the central Rust API directly — render the public
      // (host-reachable) API base, same source as the device install command.
      `AGENTUM_BASE_URL=${publicApiUrl()}`,
      `AGENTUM_API_KEY=${apiKeyValue}`,
      `AGENTUM_AGENT_NAME=${agentNameValue}`,
      `# Optional — local PDP decision + in-house LLM proxy (keeps traffic on the agent host):`,
      `# AGENTUM_PDP_URL=http://127.0.0.1:7080`,
      `# AGENTUM_PDP_PROXY_URL=http://127.0.0.1:7081`,
      `# AGENTUM_PDP_SERVICE_TOKEN=<your PDP service token>`,
      `# AGENTUM_AUDIT_API_KEY=<an agent-scoped key for the PDP audit shipper>`,
    ].join("\n")

    const codeBlock = [
      `// Node / Next.js (instrumentation or server boot):`,
      `import { init } from "@lupid/agentum-sdk"`,
      ``,
      `await init({}) // reads the AGENTUM_* env above`,
    ].join("\n")

    // The env block embeds the `ak_…` key in plaintext, so it counts as a
    // secret-bearing block: masked by default, revealed on click. The
    // displayed text masks the key value; the copy always copies the real
    // env block so the paste is functional.
    const maskedApiKeyValue = apiKey ? "ak_••••••••••••••••" : apiKeyValue
    const envBlockRevealed = revealedSecrets.has("env")
    const envBlockDisplay = envBlockRevealed
      ? envBlock
      : envBlock.replace(apiKeyValue, maskedApiKeyValue)

    const jwtRevealed = revealedSecrets.has("jwt")
    const jwtDisplay = jwtRevealed
      ? created.credential.session_jwt
      : "•".repeat(32)

    return (
      <div
        className="max-w-3xl flex flex-col gap-6"
        data-testid="project-wizard"
      >
        <header className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            Project created
          </h1>
          <p className="text-body text-muted-foreground">
            Copy the setup below into your agent&apos;s runtime, then head to
            the project to wire up policies and integrations.
          </p>
        </header>

        <section
          className="flex flex-col gap-5"
          data-testid="wizard-step-credential-panel"
        >
          <div
            className="rounded-md border border-amber-400/40 bg-amber-50 dark:bg-amber-950/30 px-3 py-2.5 text-body text-fg-secondary"
            role="alert"
          >
            <span className="font-medium">
              These credentials are shown ONCE.
            </span>{" "}
            Copy them now — we never display them again, and we cannot recover
            them for you.
          </div>

          {/* 1. Install */}
          <div className="flex flex-col gap-2">
            <span className="text-meta font-mono text-fg-tertiary">
              1 · Install the Lupid SDK
            </span>
            <div className="flex items-stretch gap-2">
              <pre
                data-testid="wizard-install-block"
                className="flex-1 min-w-0 overflow-x-auto rounded-md border border-border bg-muted/20 px-3 py-2.5 font-mono text-meta text-fg-secondary"
              >
                {installBlock}
              </pre>
              <button
                type="button"
                onClick={() => copyToClipboard("install", installBlock)}
                data-testid="wizard-install-copy"
                className="inline-flex h-9 shrink-0 items-center rounded-md border border-border px-3 text-body font-medium text-foreground hover:bg-accent/40 transition-colors"
              >
                {copiedBlock === "install" ? "Copied" : "Copy"}
              </button>
            </div>
          </div>

          {/* 2. .env */}
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-meta font-mono text-fg-tertiary">
                2 · .env
              </span>
              <div className="flex items-center gap-2">
                {apiKey && (
                  <button
                    type="button"
                    onClick={() => toggleReveal("env")}
                    data-testid="wizard-env-reveal"
                    className="text-meta text-muted-foreground hover:text-foreground underline-offset-2 hover:underline transition-colors"
                  >
                    {envBlockRevealed ? "Hide key" : "Reveal key"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => copyToClipboard("env", envBlock)}
                  data-testid="wizard-env-copy"
                  className="inline-flex h-7 shrink-0 items-center rounded-md border border-border px-2.5 text-meta font-medium text-foreground hover:bg-accent/40 transition-colors"
                >
                  {copiedBlock === "env" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>
            <pre
              data-testid="wizard-env-block"
              className="overflow-x-auto rounded-md border border-border bg-muted/20 px-3 py-2.5 font-mono text-meta text-fg-secondary"
            >
              {envBlockDisplay}
            </pre>
            {!apiKey && (
              <p
                className="text-meta text-muted-foreground"
                data-testid="wizard-env-no-key-note"
              >
                No agent key was minted with this project. Mint an{" "}
                <code className="font-mono text-fg-secondary">ak_…</code> key
                on the{" "}
                <Link
                  href={`/workspaces/${ws}/projects/${created.project_id}/api-keys`}
                  className="text-fg-secondary underline underline-offset-2 hover:text-foreground"
                >
                  Keys tab
                </Link>{" "}
                and paste it as{" "}
                <code className="font-mono text-fg-secondary">
                  AGENTUM_API_KEY
                </code>
                .
              </p>
            )}
          </div>

          {/* 3. Code */}
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-meta font-mono text-fg-tertiary">
                3 · Boot the SDK
              </span>
              <button
                type="button"
                onClick={() => copyToClipboard("code", codeBlock)}
                data-testid="wizard-code-copy"
                className="inline-flex h-7 shrink-0 items-center rounded-md border border-border px-2.5 text-meta font-medium text-foreground hover:bg-accent/40 transition-colors"
              >
                {copiedBlock === "code" ? "Copied" : "Copy"}
              </button>
            </div>
            <pre
              data-testid="wizard-code-block"
              className="overflow-x-auto rounded-md border border-border bg-muted/20 px-3 py-2.5 font-mono text-meta text-fg-secondary"
            >
              {codeBlock}
            </pre>
            <p className="text-meta text-muted-foreground">
              All model and tool calls from this process are now governed.
              To keep traffic on the agent host, point your provider base URL
              at the local proxy (e.g.{" "}
              <code className="font-mono text-fg-secondary">
                DEEPSEEK_PROXY_URL=$AGENTUM_PDP_PROXY_URL/proxy/deepseek/v1
              </code>
              ) to keep traffic local.
            </p>
          </div>

          {/* Identifiers + one-time bootstrap token */}
          <div className="flex flex-col gap-2 rounded-md border border-border bg-muted/15 px-3 py-3">
            <p className="text-meta text-muted-foreground">
              Agent ID:{" "}
              <code className="font-mono text-fg-secondary">
                {created.agent.agent_id}
              </code>
            </p>
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-meta text-muted-foreground">
                  One-time bootstrap token (
                  <code className="font-mono text-fg-secondary">
                    session_jwt
                  </code>
                  ) — valid for first boot; prefer{" "}
                  <code className="font-mono text-fg-secondary">
                    AGENTUM_API_KEY
                  </code>{" "}
                  above.
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => toggleReveal("jwt")}
                    data-testid="wizard-jwt-reveal"
                    className="text-meta text-muted-foreground hover:text-foreground underline-offset-2 hover:underline transition-colors"
                  >
                    {jwtRevealed ? "Hide" : "Reveal"}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      copyToClipboard("jwt", created.credential.session_jwt)
                    }
                    data-testid="wizard-jwt-copy"
                    className="inline-flex h-7 shrink-0 items-center rounded-md border border-border px-2.5 text-meta font-medium text-foreground hover:bg-accent/40 transition-colors"
                  >
                    {copiedBlock === "jwt" ? "Copied" : "Copy"}
                  </button>
                </div>
              </div>
              <code
                data-testid="wizard-create-credential"
                className={cn(
                  "min-w-0 truncate rounded-md border border-border bg-muted/30",
                  "px-2.5 py-1.5 font-mono text-meta text-fg-secondary",
                )}
              >
                {jwtDisplay}
              </code>
            </div>
          </div>

          <div className="flex items-center justify-end">
            <button
              type="button"
              onClick={() =>
                router.push(
                  `/workspaces/${ws}/projects/${created.project_id}`,
                )
              }
              data-testid="wizard-go-to-project"
              className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-body font-medium text-primary-foreground hover:bg-primary/90 transition-colors"
            >
              Go to project →
            </button>
          </div>
        </section>
      </div>
    )
  }

  const inputClass = (invalid: boolean) =>
    cn(
      "h-8 w-full rounded-md border bg-background px-2.5 text-body text-foreground outline-none",
      "placeholder:text-fg-tertiary focus-visible:ring-2 focus-visible:ring-ring/40",
      invalid
        ? "border-destructive/60"
        : "border-border focus-visible:border-primary/40",
    )
  const textareaClass = cn(
    "w-full rounded-md border bg-background px-2.5 py-1.5 text-body text-foreground outline-none",
    "placeholder:text-fg-tertiary focus-visible:ring-2 focus-visible:ring-ring/40 resize-none",
    "border-border focus-visible:border-primary/40",
  )
  const selectClass = cn(
    "h-8 w-full rounded-md border border-border bg-background px-2.5 text-body text-foreground outline-none",
    "focus-visible:ring-2 focus-visible:ring-ring/40",
  )
  const secondaryBtn =
    "inline-flex h-8 items-center rounded-md border border-border px-3 text-body font-medium text-muted-foreground hover:text-foreground hover:bg-accent/40 transition-colors"
  const primaryBtn =
    "inline-flex h-8 items-center rounded-md bg-primary px-3 text-body font-medium text-primary-foreground hover:bg-primary/90 transition-colors disabled:opacity-60 disabled:cursor-not-allowed"

  const isAgentLike = kind === "agent" || kind === "infra"
  const kindOption = KIND_OPTIONS.find((o) => o.id === kind) ?? null
  const agentNameLabel = kind === "infra" ? "Cluster name" : "Agent name"
  const linuxTierLabel =
    LINUX_TIER_OPTIONS.find((o) => o.id === endpointLinuxTier)?.label ??
    endpointLinuxTier
  const platformLabels = PLATFORM_OPTIONS.filter((o) =>
    endpointPlatforms.has(o.id),
  ).map((o) => o.label)

  return (
    <div className="max-w-3xl flex flex-col gap-6" data-testid="project-wizard">
      <PageHeader
        icon={FolderPlus}
        title="New project"
        description="A project governs one kind of agent: its policies, approvals and add-ons."
        testId="wizard-page-header"
      />

      <WizardStepper
        steps={[
          { index: 1, label: "What are you governing?", enabled: true },
          { index: 2, label: "Name", enabled: kindValid },
        ]}
        current={currentStep}
        onSelect={(step) => {
          if (step.index === 1 || step.index === 2) goToStep(step.index)
        }}
      />

      {/* Step 1 — What are you governing? The irreversible choice comes
          first, as ONE control (three cards); the old duplicate pill
          toggle is gone (UX-50). */}
      {currentStep === 1 && (
        <section
          className="flex flex-col gap-5"
          data-testid="wizard-step-1-panel"
        >
          <header className="flex flex-col gap-1">
            <h2 className="text-subhead font-semibold text-foreground">
              What are you governing?
            </h2>
            <p className="text-body text-fg-secondary">
              Pick where your AI agents run. Lupid sets up the right way to
              watch and control them.
            </p>
          </header>

          <div
            className="grid grid-cols-1 md:grid-cols-3 gap-3"
            role="radiogroup"
            aria-label="What are you governing?"
          >
            {KIND_OPTIONS.map((opt) => {
              const isSelected = kind === opt.id
              const Icon = opt.Icon
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  onClick={() => selectKind(opt.id)}
                  data-testid={`wizard-kind-${opt.id}`}
                  className={cn(
                    "flex flex-col gap-3 rounded-lg border p-4 text-left",
                    "transition-colors duration-150",
                    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                    isSelected
                      ? "border-primary bg-primary/5 ring-1 ring-primary/40"
                      : "border-border bg-card hover:bg-surface-2",
                  )}
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="flex size-9 items-center justify-center rounded-lg bg-surface-2 text-fg-secondary">
                      <Icon className="size-5" />
                    </span>
                    <span
                      aria-hidden
                      className={cn(
                        "flex size-4 items-center justify-center rounded-full border",
                        isSelected
                          ? "border-primary bg-primary"
                          : "border-border",
                      )}
                    >
                      {isSelected && (
                        <span className="size-1.5 rounded-full bg-primary-foreground" />
                      )}
                    </span>
                  </span>
                  <span className="flex flex-col gap-0.5">
                    <span className="text-subhead font-semibold text-foreground">
                      {opt.label}
                    </span>
                    <span className="text-body font-medium text-fg-secondary">
                      {opt.tagline}
                    </span>
                  </span>
                  <span
                    className="text-body text-foreground"
                    data-testid={`wizard-kind-${opt.id}-example`}
                  >
                    {opt.example}
                  </span>
                  <ul className="flex flex-col gap-1 text-meta text-fg-secondary">
                    {opt.bullets.map((b) => (
                      <li key={b} className="flex gap-1.5">
                        <span aria-hidden className="text-fg-tertiary">
                          •
                        </span>
                        <span>{b}</span>
                      </li>
                    ))}
                  </ul>
                </button>
              )
            })}
          </div>

          <p
            className="flex items-center gap-1.5 text-meta text-fg-secondary"
            data-testid="wizard-kind-lock-disclosure"
          >
            <Lock className="size-3.5 shrink-0" aria-hidden />
            Can&apos;t be changed later. To govern a different kind of agent,
            create another project.
          </p>

          <div className="flex items-center justify-between">
            <Link href={`/workspaces/${ws}`} className={secondaryBtn}>
              Cancel
            </Link>
            <button
              type="button"
              onClick={() => goToStep(2)}
              disabled={!kindValid}
              data-testid="wizard-step-1-next"
              className={primaryBtn}
            >
              Next
            </button>
          </div>
        </section>
      )}

      {/* Step 2 — Name. Everything optional or derived lives under
          "Advanced". */}
      {currentStep === 2 && kind !== null && (
        <section
          className="flex flex-col gap-5"
          data-testid="wizard-step-2-panel"
        >
          <header className="flex flex-col gap-1">
            <h2 className="text-subhead font-semibold text-foreground">
              Name your project
            </h2>
            {kindOption && (
              <p className="text-body text-fg-secondary">
                {kindOption.label} · {kindOption.tagline}.{" "}
                <button
                  type="button"
                  onClick={() => goToStep(1)}
                  data-testid="wizard-change-kind"
                  className="font-medium text-primary underline-offset-2 hover:underline"
                >
                  Change
                </button>
              </p>
            )}
          </header>

          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="project-name"
              className="text-body font-medium text-foreground"
            >
              Project name<span className="ml-1 text-destructive">*</span>
            </label>
            <input
              id="project-name"
              type="text"
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              data-testid="project-name-input"
              className={inputClass(nameError !== null)}
              placeholder={
                kind === "endpoint"
                  ? "Engineering laptops"
                  : kind === "infra"
                    ? "Prod cluster"
                    : "Support Copilot"
              }
              maxLength={64}
            />
            {nameError && (
              <p className="text-meta text-destructive" role="alert">
                {nameError}
              </p>
            )}
          </div>

          {/* SDK / Infra mint an agent principal; purpose + framework are
              required by the create contract, so they stay visible. */}
          {isAgentLike && (
            <>
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor={kind === "infra" ? "infra-agent-purpose" : "agent-purpose"}
                  className="text-body font-medium text-foreground"
                >
                  What does it do?<span className="ml-1 text-destructive">*</span>
                </label>
                <textarea
                  id={kind === "infra" ? "infra-agent-purpose" : "agent-purpose"}
                  rows={2}
                  value={purpose}
                  onChange={(e) => setPurpose(e.target.value)}
                  data-testid={
                    kind === "infra"
                      ? "infra-agent-purpose-input"
                      : "agent-purpose-input"
                  }
                  className={textareaClass}
                  placeholder={
                    kind === "infra"
                      ? "What runs on this cluster and which agents it governs."
                      : "What this agent does, where it runs, who it serves."
                  }
                  maxLength={1000}
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor={kind === "infra" ? "infra-agent-framework" : "agent-framework"}
                  className="text-body font-medium text-foreground"
                >
                  Framework<span className="ml-1 text-destructive">*</span>
                </label>
                <select
                  id={kind === "infra" ? "infra-agent-framework" : "agent-framework"}
                  value={framework}
                  onChange={(e) => setFramework(e.target.value)}
                  data-testid={
                    kind === "infra"
                      ? "infra-agent-framework-select"
                      : "agent-framework-select"
                  }
                  className={selectClass}
                >
                  {FRAMEWORK_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </>
          )}

          {kind === "endpoint" && (
            <div
              className="rounded-md border border-border bg-muted/15 px-3 py-3"
              data-testid="endpoint-enroll-guidance"
            >
              <p className="text-body font-medium text-foreground">
                You&apos;ll enroll machines next
              </p>
              <p className="text-meta text-fg-secondary mt-1">
                After you create the project you get a one-line install
                command to run on each Linux machine. You can also enroll
                devices later from the Devices page.
              </p>
            </div>
          )}

          {/* Advanced — derived and optional settings. */}
          <div className="flex flex-col rounded-md border border-border">
            <button
              type="button"
              onClick={() => setAdvancedOpen((v) => !v)}
              aria-expanded={showAdvanced}
              aria-controls="wizard-advanced-panel"
              data-testid="wizard-advanced-toggle"
              className="flex items-center justify-between gap-2 px-3 py-2.5 text-left"
            >
              <span className="flex items-center gap-1.5 text-body font-medium text-foreground">
                {showAdvanced ? (
                  <ChevronDown className="size-4" aria-hidden />
                ) : (
                  <ChevronRight className="size-4" aria-hidden />
                )}
                Advanced
              </span>
              {!showAdvanced && (
                <span className="truncate text-meta text-fg-tertiary">
                  {kind === "endpoint"
                    ? "Slug, agent name, platforms, Linux tier, add-ons"
                    : "Slug, agent name, starting add-ons"}
                </span>
              )}
            </button>

            {showAdvanced && (
              <div
                id="wizard-advanced-panel"
                data-testid="wizard-advanced-panel"
                className="flex flex-col gap-5 border-t border-border px-3 pb-4 pt-4"
              >
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="project-slug"
                    className="text-body font-medium text-foreground"
                  >
                    URL slug
                  </label>
                  <input
                    id="project-slug"
                    type="text"
                    value={slugTouched ? slug : deriveSlug(name)}
                    onChange={(e) => {
                      setSlug(e.target.value)
                      setSlugTouched(true)
                    }}
                    data-testid="project-slug-input"
                    className={inputClass(
                      slugError !== null || conflictField === "slug",
                    )}
                    placeholder="support-copilot"
                    maxLength={64}
                  />
                  <p className="text-meta text-fg-secondary">
                    Made from the project name. Lowercase letters, numbers and
                    hyphens.
                  </p>
                  {slugError && (
                    <p className="text-meta text-destructive" role="alert">
                      {slugError}
                    </p>
                  )}
                </div>

                {isAgentLike ? (
                  <div className="flex flex-col gap-1.5">
                    <label
                      htmlFor={kind === "infra" ? "infra-agent-name" : "agent-name"}
                      className="text-body font-medium text-foreground"
                    >
                      {agentNameLabel}
                    </label>
                    <input
                      id={kind === "infra" ? "infra-agent-name" : "agent-name"}
                      type="text"
                      value={effectiveAgentName}
                      onChange={(e) => {
                        setAgentName(e.target.value)
                        setAgentNameTouched(true)
                      }}
                      data-testid={
                        kind === "infra"
                          ? "infra-agent-name-input"
                          : "agent-name-input"
                      }
                      className={inputClass(
                        agentNameError !== null || conflictField === "agent",
                      )}
                      placeholder={
                        kind === "infra" ? "prod-cluster" : "support-copilot"
                      }
                      maxLength={64}
                    />
                    <p className="text-meta text-fg-secondary">
                      Made from the project name. Shown in policies and
                      activity. Lowercase letters, numbers and hyphens.
                    </p>
                    {agentNameError && (
                      <p className="text-meta text-destructive" role="alert">
                        {agentNameError}
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    <label
                      htmlFor="endpoint-display"
                      className="text-body font-medium text-foreground"
                    >
                      Agent name
                    </label>
                    <input
                      id="endpoint-display"
                      type="text"
                      value={effectiveEndpointDisplayName}
                      onChange={(e) => {
                        setEndpointDisplayName(e.target.value)
                        setEndpointDisplayNameTouched(true)
                      }}
                      data-testid="endpoint-display-input"
                      className={inputClass(
                        endpointDisplayNameError !== null ||
                          conflictField === "agent",
                      )}
                      placeholder="engineering-laptops"
                      maxLength={64}
                    />
                    <p className="text-meta text-fg-secondary">
                      Made from the project name. Names this project&apos;s
                      devices in policies and activity.
                    </p>
                    {endpointDisplayNameError && (
                      <p className="text-meta text-destructive" role="alert">
                        {endpointDisplayNameError}
                      </p>
                    )}
                  </div>
                )}

                {kind === "endpoint" && (
                  <>
                    {/* Target platforms. Backend requires a non-empty
                        `target_platforms` list and rejects `macos` /
                        `windows` (422 `endpoint_platform_unsupported`) at
                        v1, so those tiles are disabled. */}
                    <div className="flex flex-col gap-2">
                      <span className="text-body font-medium text-foreground">
                        Platforms
                      </span>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                        {PLATFORM_OPTIONS.map((opt) => {
                          const isSelected = endpointPlatforms.has(opt.id)
                          const isDisabled = !opt.available
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              disabled={isDisabled}
                              onClick={() => {
                                if (isDisabled) return
                                setEndpointPlatforms((prev) => {
                                  const next = new Set(prev)
                                  if (next.has(opt.id)) next.delete(opt.id)
                                  else next.add(opt.id)
                                  return next
                                })
                              }}
                              data-testid={`endpoint-platforms-${opt.id}`}
                              aria-pressed={isSelected}
                              aria-disabled={isDisabled}
                              className={cn(
                                "flex flex-col gap-1 rounded-md border p-3 text-left",
                                "transition-colors duration-150",
                                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                                isSelected
                                  ? "border-primary/60 bg-primary/5"
                                  : "border-border bg-card hover:bg-card/80",
                                isDisabled &&
                                  "opacity-55 cursor-not-allowed hover:bg-card",
                              )}
                            >
                              <span className="text-body font-medium text-foreground">
                                {opt.label}
                              </span>
                              <span className="text-meta text-fg-secondary">
                                {opt.description}
                              </span>
                            </button>
                          )
                        })}
                      </div>
                      {endpointPlatforms.size === 0 && (
                        <p
                          className="text-meta text-destructive"
                          role="alert"
                          data-testid="endpoint-platforms-error"
                        >
                          Pick at least one platform to continue.
                        </p>
                      )}
                    </div>

                    {/* Linux tier. Required when Linux ∈ platforms
                        (backend: `linux_tier_preference_required`). */}
                    {endpointPlatforms.has("linux") && (
                      <div className="flex flex-col gap-2">
                        <span className="text-body font-medium text-foreground">
                          How Linux machines capture traffic
                        </span>
                        <div className="flex flex-col gap-2">
                          {LINUX_TIER_OPTIONS.map((opt) => {
                            const isSelected = endpointLinuxTier === opt.id
                            return (
                              <label
                                key={opt.id}
                                className={cn(
                                  "flex items-start gap-3 rounded-md border p-3 cursor-pointer",
                                  "transition-colors duration-150",
                                  isSelected
                                    ? "border-primary/60 bg-primary/5"
                                    : "border-border bg-card hover:bg-card/80",
                                )}
                              >
                                <input
                                  type="radio"
                                  name="endpoint-linux-tier"
                                  value={opt.id}
                                  checked={isSelected}
                                  onChange={() => setEndpointLinuxTier(opt.id)}
                                  data-testid={`endpoint-linux-tier-${opt.id}`}
                                  className="mt-1 size-4 accent-primary"
                                />
                                <span className="flex flex-col gap-0.5">
                                  <span className="text-body font-medium text-foreground">
                                    {opt.label}
                                  </span>
                                  <span className="text-meta text-fg-secondary">
                                    {opt.description}
                                  </span>
                                </span>
                              </label>
                            )
                          })}
                        </div>
                      </div>
                    )}
                  </>
                )}

                {/* Starting add-ons — Quick-start bundle (archetype, SDK /
                    Infra only) + individual toggles. Mandatory + default-on
                    add-ons are already seeded whether or not this is open. */}
                <div className="flex flex-col gap-2" data-testid="wizard-addons-section">
                  <span className="text-body font-medium text-foreground">
                    Starting add-ons
                  </span>
                  <p className="text-meta text-fg-secondary">
                    {isAgentLike
                      ? "Pick a preset or turn add-ons on one by one. Required add-ons stay on. You can change any of this later on the Add-ons page."
                      : "Required add-ons stay on. You can change any of this later on the Add-ons page."}
                  </p>

                  {isAgentLike && !catalog.isLoading && !catalog.isError && (
                    <div
                      className="flex flex-col gap-2 rounded-md border border-border bg-card p-3"
                      data-testid="wizard-bundle-row"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-body font-medium text-foreground">
                          Quick-start preset{" "}
                          <span className="text-meta font-normal text-fg-secondary">
                            (optional)
                          </span>
                        </span>
                        {archetype && (
                          <button
                            type="button"
                            onClick={clearBundle}
                            data-testid="wizard-bundle-clear"
                            className="text-meta text-fg-secondary hover:text-foreground underline-offset-2 hover:underline transition-colors"
                          >
                            Clear preset
                          </button>
                        )}
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-1">
                        {ARCHETYPES.filter((a) => a.id !== "custom").map((opt) => {
                          const isSelected = archetype === opt.id
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              onClick={() => applyBundle(opt.id)}
                              data-testid={`wizard-archetype-${opt.id}`}
                              aria-pressed={isSelected}
                              className={cn(
                                "flex flex-col gap-1 rounded-md border p-2.5 text-left",
                                "transition-colors duration-150",
                                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                                isSelected
                                  ? "border-primary/60 bg-primary/5"
                                  : "border-border bg-card hover:bg-card/80",
                              )}
                            >
                              <span className="text-body font-medium text-foreground">
                                {opt.label}
                              </span>
                              <span className="text-meta text-fg-secondary line-clamp-2">
                                {opt.description}
                              </span>
                            </button>
                          )
                        })}
                      </div>
                      {archetype && bundleEntries.length > 0 && (
                        <p className="text-meta text-fg-secondary">
                          {bundleEntries.length} add-on
                          {bundleEntries.length === 1 ? "" : "s"} turned on by
                          this preset (marked below).
                        </p>
                      )}
                      {archetype && bundleEntries.length === 0 && (
                        <p className="text-meta text-fg-secondary">
                          This preset adds nothing extra for {KIND_LABEL[kind]}{" "}
                          projects.
                        </p>
                      )}
                    </div>
                  )}

                  {catalog.isLoading && (
                    <div className="flex flex-col gap-2" aria-hidden>
                      {[0, 1, 2].map((i) => (
                        <div
                          key={i}
                          className="h-14 rounded-md border border-border bg-muted/20 animate-pulse"
                        />
                      ))}
                    </div>
                  )}

                  {!catalog.isLoading &&
                    !catalog.isError &&
                    recommendedEntries.length === 0 && (
                      <div
                        className="rounded-md border border-border bg-muted/20 px-3 py-3 text-body text-fg-secondary"
                        data-testid="wizard-recommendations-empty"
                      >
                        No add-ons are available for {KIND_LABEL[kind]}{" "}
                        projects yet. You can add them later from the Add-ons
                        page.
                      </div>
                    )}

                  {!catalog.isLoading &&
                    !catalog.isError &&
                    recommendedEntries.length > 0 && (
                      <div className="flex flex-col gap-2">
                        {recommendedEntries.map((entry) => {
                          const isOn = enabledAddons.has(entry.id)
                          const isMandatory = entry.default_state === "mandatory"
                          const inBundle =
                            archetype !== null &&
                            entry.recommended_for_archetypes.includes(archetype)
                          return (
                            <button
                              key={entry.id}
                              type="button"
                              onClick={() => toggleAddon(entry)}
                              disabled={isMandatory}
                              data-testid={`wizard-addon-toggle-${entry.id}`}
                              aria-pressed={isOn}
                              className={cn(
                                "flex items-start justify-between gap-3 rounded-md border p-3 text-left",
                                "transition-colors duration-150",
                                "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                                isOn
                                  ? "border-primary/60 bg-primary/5"
                                  : "border-border bg-card hover:bg-card/80",
                                isMandatory && "cursor-default",
                              )}
                            >
                              <span className="flex flex-col gap-0.5 min-w-0">
                                <span className="flex flex-wrap items-center gap-2">
                                  <span className="text-body font-medium text-foreground">
                                    {entry.name}
                                  </span>
                                  {isMandatory && (
                                    <span className="text-meta text-fg-secondary border border-border rounded-sm px-1.5">
                                      Required
                                    </span>
                                  )}
                                  {inBundle && !isMandatory && (
                                    <span className="text-meta text-primary border border-primary/40 rounded-sm px-1.5">
                                      In preset
                                    </span>
                                  )}
                                </span>
                                <span className="text-meta text-fg-secondary">
                                  {/* The plain one-liner first; the long
                                      description is the fallback. */}
                                  {entry.tagline || entry.description}
                                </span>
                              </span>
                              <span
                                className={cn(
                                  "inline-flex h-5 w-9 shrink-0 items-center rounded-full border",
                                  "transition-colors duration-150",
                                  isOn
                                    ? "border-primary bg-primary"
                                    : "border-border bg-muted",
                                )}
                                aria-hidden
                              >
                                <span
                                  className={cn(
                                    "inline-block size-4 rounded-full bg-background shadow-sm",
                                    "transition-transform duration-150",
                                    isOn ? "translate-x-4" : "translate-x-0.5",
                                  )}
                                />
                              </span>
                            </button>
                          )
                        })}
                      </div>
                    )}
                </div>
              </div>
            )}
          </div>

          {catalog.isError && (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2.5"
              role="alert"
              data-testid="wizard-catalog-error"
            >
              <p className="text-body text-foreground">
                Couldn&apos;t load the add-on list:{" "}
                {(catalog.error as Error)?.message ?? "Unknown error"}
              </p>
              <button
                type="button"
                onClick={() => void catalog.refetch()}
                className={secondaryBtn}
              >
                Retry
              </button>
            </div>
          )}

          {/* Summary — replaces the old Confirm step. */}
          <dl
            className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 rounded-md bg-surface-2 px-3 py-3 text-body"
            data-testid="wizard-summary"
          >
            <dt className="text-fg-secondary">Kind</dt>
            <dd className="text-foreground" data-testid="wizard-confirm-kind">
              {KIND_LABEL[kind]}
            </dd>
            <dt className="text-fg-secondary">{agentNameLabel}</dt>
            <dd className="font-mono text-meta leading-5 text-foreground">
              {(kind === "endpoint"
                ? effectiveEndpointDisplayName
                : effectiveAgentName
              ).trim() || "—"}
            </dd>
            {kind === "endpoint" && (
              <>
                <dt className="text-fg-secondary">Platforms</dt>
                <dd
                  className="text-foreground"
                  data-testid="wizard-confirm-platforms"
                >
                  {platformLabels.length === 0
                    ? "—"
                    : platformLabels.join(", ")}
                  {endpointPlatforms.has("linux") && (
                    <span
                      className="text-fg-secondary"
                      data-testid="wizard-confirm-linux-tier"
                      data-tier={endpointLinuxTier}
                    >
                      {" "}
                      · {linuxTierLabel}
                    </span>
                  )}
                </dd>
              </>
            )}
            {isAgentLike && archetype && (
              <>
                <dt className="text-fg-secondary">Preset</dt>
                <dd className="text-foreground">
                  {ARCHETYPES.find((a) => a.id === archetype)?.label ?? archetype}
                </dd>
              </>
            )}
            <dt className="text-fg-secondary">Add-ons</dt>
            <dd className="text-foreground" data-testid="wizard-confirm-addons">
              {catalog.isLoading
                ? "Loading…"
                : enabledAddons.size === 0
                  ? "None"
                  : `${enabledAddons.size} on`}
            </dd>
          </dl>

          {operatorEmail.length === 0 && (
            <p className="text-meta text-fg-secondary">
              You&apos;ll be set as the owner of the project&apos;s agent.
            </p>
          )}

          {submitError && (
            <p
              className="text-body text-destructive"
              role="alert"
              data-testid="wizard-submit-error"
            >
              {submitError}
            </p>
          )}

          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => goToStep(1)}
              data-testid="wizard-step-2-back"
              className={secondaryBtn}
            >
              Back
            </button>
            <button
              type="button"
              onClick={handleCreate}
              disabled={!canCreate}
              data-testid="wizard-create-project"
              className={primaryBtn}
            >
              {createMutation.isPending
                ? "Creating…"
                : kind === "endpoint"
                  ? "Create endpoint project"
                  : kind === "infra"
                    ? "Create infra project"
                    : "Create project"}
            </button>
          </div>
        </section>
      )}
    </div>
  )
}
