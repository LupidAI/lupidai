"use client"
import { useState, KeyboardEvent, useEffect } from "react"
import Link from "next/link"
import { useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Plus, X, Pencil, Trash2 } from "lucide-react"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import {
  Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle, SheetTrigger,
} from "@/components/ui/sheet"
import { FormField, FormActions } from "@/components/ui/form"
import { api } from "@/lib/api"
import { agentUpdateSchema, type AgentUpdateForm } from "@/lib/api"
import { BrandIcon } from "@/components/brand/brand-icon"
import type { Agent, AgentCapabilities, AgentMcpServer } from "@/lib/types"

function TagInput({ value, onChange, placeholder }: {
  value: string[]
  onChange: (v: string[]) => void
  placeholder: string
}) {
  const [input, setInput] = useState("")
  const add = () => {
    const t = input.trim()
    if (t && !value.includes(t)) onChange([...value, t])
    setInput("")
  }
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") { e.preventDefault(); add() }
    if (e.key === "Backspace" && !input && value.length > 0) onChange(value.slice(0, -1))
  }
  return (
    <div className="space-y-1.5">
      <div className="flex gap-1.5">
        <Input value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={onKey} placeholder={placeholder} className="flex-1" />
        <button
          type="button"
          onClick={add}
          className="size-9 flex items-center justify-center rounded-md border border-border/35 text-fg-tertiary hover:text-foreground hover:border-border/55 hover:bg-muted/12 transition-all"
        >
          <Plus className="h-3.5 w-3.5" />
        </button>
      </div>
      {value.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {value.map((tag) => (
            <Badge key={tag} variant="secondary" className="gap-1 text-xs">
              {tag}
              <button type="button" onClick={() => onChange(value.filter(t => t !== tag))}>
                <X className="h-3 w-3" />
              </button>
            </Badge>
          ))}
        </div>
      )}
    </div>
  )
}

const FRAMEWORKS = ["openai", "langchain", "crewai", "autogen", "anthropic", "librechat", "lobehub", "custom"]
const TRUST_LEVELS = ["low", "medium", "high"]

// Capabilities-v2 surface. Order is intentional (most-frequently-toggled
// first), labels match what the AgentCapabilitiesPanel renders so an
// operator's mental model stays consistent across read + edit.
const CAPABILITY_FIELDS: Array<{
  key: keyof AgentCapabilities
  label: string
  hint: string
}> = [
  { key: "web_search",       label: "Web Search",       hint: "Agent can fetch live web pages or search results." },
  { key: "file_search",      label: "File Search",      hint: "Agent can read uploaded documents / RAG corpora." },
  { key: "execute_code",     label: "Execute Code",     hint: "Agent can run code in a sandbox or shell." },
  { key: "image_generation", label: "Image Generation", hint: "Agent can synthesise images." },
  { key: "ocr",              label: "OCR",              hint: "Agent can extract text from images / PDFs." },
  { key: "artifacts",        label: "Artifacts",        hint: "Agent can produce structured outputs / files." },
  { key: "chain",            label: "Chain",            hint: "Agent can call sub-agents or compose multi-step plans." },
  { key: "memory",           label: "Memory",           hint: "Agent persists state across turns (vector store, threads, etc.)." },
]

const MCP_TRANSPORTS = ["stdio", "streamable-http", "sse", "unknown"]

// Snapshot of the agent's current editable state, used both as the RHF
// `defaultValues` and as the dirty-tracking baseline. Mirrors the raw-useState
// seed the drawer used before the RHF migration — same fields, same defaults.
function agentToForm(agent: Agent): AgentUpdateForm {
  return {
    owner_email: agent.owner_email,
    purpose: agent.purpose,
    framework: agent.framework,
    trust_level: agent.trust_level,
    declared_tools: agent.declared_tools,
    data_classes: agent.data_classes,
    capabilities: agent.capabilities ?? {},
    mcp_servers: agent.mcp_servers ?? [],
  }
}

export function EditAgentSheet({
  agent,
  wsId,
  pId,
}: {
  agent: Agent
  wsId: string
  pId: string
}) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)

  const {
    register,
    handleSubmit,
    watch,
    setValue,
    reset,
    formState: { errors },
  } = useForm<AgentUpdateForm>({
    resolver: zodResolver(agentUpdateSchema),
    defaultValues: agentToForm(agent),
  })

  // Watched values for the controlled (non-`register`) fields — Select,
  // checkbox grid, and TagInputs need a live value to render.
  const framework = watch("framework")
  const trustLevel = watch("trust_level")
  const declaredTools = watch("declared_tools")
  const dataClasses = watch("data_classes")
  const capabilities = watch("capabilities")
  const mcpServers = watch("mcp_servers")

  // Reset form when agent data changes or sheet re-opens. Preserves the exact
  // pre-migration behavior: on (re)open, snap every field back to the agent's
  // current server state.
  useEffect(() => {
    if (open) {
      reset(agentToForm(agent))
    }
  }, [open, agent, reset])

  // Dirty tracking — Save Changes is disabled until something differs from
  // the initial snapshot. Cheap structural compare via JSON.stringify; sets
  // are small (declared_tools, data_classes are < 100 items in practice).
  // Identical comparison to the pre-migration `isDirty`.
  const isDirty =
    watch("owner_email") !== agent.owner_email ||
    watch("purpose") !== agent.purpose ||
    framework !== agent.framework ||
    trustLevel !== agent.trust_level ||
    JSON.stringify(declaredTools) !== JSON.stringify(agent.declared_tools) ||
    JSON.stringify(dataClasses) !== JSON.stringify(agent.data_classes) ||
    JSON.stringify(capabilities) !==
      JSON.stringify(agent.capabilities ?? {}) ||
    JSON.stringify(mcpServers) !== JSON.stringify(agent.mcp_servers ?? [])

  const mcpDirty =
    JSON.stringify(mcpServers) !== JSON.stringify(agent.mcp_servers ?? [])

  const toggleCapability = (key: keyof AgentCapabilities) => {
    setValue("capabilities", { ...capabilities, [key]: !capabilities[key] }, { shouldDirty: true })
  }

  const addMcpServer = () => {
    setValue("mcp_servers", [...mcpServers, { server_name: "", transport: "stdio", upstream: "", tools: [] }], { shouldDirty: true })
  }
  const removeMcpServer = (idx: number) => {
    setValue("mcp_servers", mcpServers.filter((_, i) => i !== idx), { shouldDirty: true })
  }
  const patchMcpServer = (idx: number, patch: Partial<AgentMcpServer>) => {
    setValue("mcp_servers", mcpServers.map((s, i) => (i === idx ? { ...s, ...patch } : s)), { shouldDirty: true })
  }

  // Hybrid save:
  //  • `PUT /workspaces/:ws/projects/:p/agents/:id` — the canonical
  //    dashboard-edit endpoint. It routes through the Revisions
  //    orchestrator: the response is a discriminated-union
  //    `ProposalOutcome` rather than the raw `Agent` shape. The mutation
  //    interprets the outcome and surfaces a toast-with-View.
  //  • `POST /sdk/register` — ONLY when mcp_servers actually changed.
  //    The PUT endpoint's UpdateAgentRequest has no `mcp_servers` field
  //    (the MCP inventory lives in a separate table and is sync'd via
  //    `sync_mcp_servers_if_changed` inside `/sdk/register`). MCP server
  //    inventory will move under its own Revision class later; for now
  //    it stays on the legacy direct path.
  //
  // Before this rewire the drawer always POSTed to `/sdk/register`, which
  // silently dropped `purpose`, `data_classes`, `owner_email`, and
  // `trust_level` (no sync helpers exist for them on that endpoint). Now
  // every visible field persists.
  type ProposalOutcome =
    | { outcome: "applied_live"; revision_id: string }
    | { outcome: "queued_awaiting_approval"; revision_id: string }

  const update = useMutation({
    mutationFn: async (data: AgentUpdateForm): Promise<ProposalOutcome> => {
      const res = (await api.agents.update(wsId, pId, agent.agent_id, {
        owner_email: data.owner_email,
        purpose: data.purpose,
        framework: data.framework,
        trust_level: data.trust_level,
        declared_tools: data.declared_tools,
        data_classes: data.data_classes,
        capabilities: data.capabilities,
      })) as unknown as ProposalOutcome

      if (mcpDirty) {
        // Drop empty MCP rows so the user can leave the form half-filled
        // without persisting blanks.
        const sanitizedMcp = data.mcp_servers
          .filter((s) => s.server_name.trim().length > 0)
          .map((s) => ({
            ...s,
            tools: s.tools.filter((t) => t.trim().length > 0),
          }))
        await api.agents.sdkRegister({
          name: agent.name,
          mcp_servers: sanitizedMcp,
        })
      }

      return res
    },
    onSuccess: (res) => {
      const shortRevId = res.revision_id.slice(0, 8)
      const revisionHref = `/workspaces/${wsId}/projects/${pId}/revisions/${res.revision_id}`
      if (res.outcome === "applied_live") {
        // D10 — fast path: change is live, link to the just-created
        // revision so the operator can audit what shipped.
        toast.success(`Saved · Revision #${shortRevId}`, {
          action: {
            label: "View",
            onClick: () => {
              window.location.href = revisionHref
            },
          },
        })
      } else {
        // D10 — queued path: operator below approval threshold;
        // revision sits in `awaiting_approval` until an Owner+ signs off.
        // Drawer closes either way to free the focus.
        toast.info(`Submitted for approval · Revision #${shortRevId}`, {
          action: {
            label: "View",
            onClick: () => {
              window.location.href = revisionHref
            },
          },
        })
      }
      qc.invalidateQueries({ queryKey: ["agent", agent.agent_id] })
      qc.invalidateQueries({ queryKey: ["agents"] })
      setOpen(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const onSubmit = (data: AgentUpdateForm) => update.mutate(data)

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger render={
        <button className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-body text-fg-tertiary hover:text-foreground hover:bg-muted/15 transition-all" />
      }>
        <Pencil className="h-3 w-3 shrink-0" /> Edit Agent
      </SheetTrigger>
      <SheetContent className="w-full sm:max-w-lg overflow-y-auto">
        <SheetHeader>
          <SheetTitle>Edit {agent.name}</SheetTitle>
          <SheetDescription>
            Changes take effect on this agent&apos;s next SDK request. Agent
            name and ID can&apos;t be changed.
          </SheetDescription>
        </SheetHeader>

        <form onSubmit={handleSubmit(onSubmit)} data-testid="edit-agent-form">
          <div className="space-y-6 py-4">
            {/* ── Identity ──────────────────────────────────────────────── */}
            <section className="space-y-3">
              <h3 className="text-meta font-mono text-fg-secondary">
                Identity
              </h3>
              <FormField
                label="Owner Email"
                htmlFor="edit-email"
                error={errors.owner_email?.message}
                errorId="edit-email-error"
              >
                <Input
                  id="edit-email"
                  type="email"
                  placeholder="owner@example.com"
                  aria-describedby={errors.owner_email ? "edit-email-error" : undefined}
                  {...register("owner_email")}
                />
              </FormField>

              <FormField
                label="Purpose"
                htmlFor="edit-purpose"
                error={errors.purpose?.message}
                errorId="edit-purpose-error"
              >
                <Textarea
                  id="edit-purpose"
                  rows={3}
                  placeholder="What this agent does and why it exists."
                  aria-describedby={errors.purpose ? "edit-purpose-error" : undefined}
                  {...register("purpose")}
                />
              </FormField>

              <FormField
                label="Framework"
                hint="Drives the SDK install snippet shown at registration; no runtime gating."
                error={errors.framework?.message}
              >
                <Select value={framework} onValueChange={(v) => setValue("framework", v ?? "", { shouldDirty: true })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {FRAMEWORKS.map(f => <SelectItem key={f} value={f} className="capitalize">{f}</SelectItem>)}
                  </SelectContent>
                </Select>
              </FormField>
            </section>

            {/* ── Behavior ──────────────────────────────────────────────── */}
            <section className="space-y-3">
              <h3 className="text-meta font-mono text-fg-secondary">
                Behavior
              </h3>
              <FormField
                label="Trust Level"
                hint="Stamped on every session JWT (`trust_level` claim) so Cedar policies can gate by it."
                error={errors.trust_level?.message}
              >
                <Select value={trustLevel} onValueChange={(v) => setValue("trust_level", (v ?? "medium") as "low" | "medium" | "high", { shouldDirty: true })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {TRUST_LEVELS.map(t => <SelectItem key={t} value={t} className="capitalize">{t}</SelectItem>)}
                  </SelectContent>
                </Select>
              </FormField>

              {/* Capabilities-v2 — eight named booleans + index-signature
                  forward-compat. Renders as a 2-column checkbox grid so all
                  eight fit above the fold without scroll. */}
              <div className="space-y-1.5" data-testid="basic-flags-section">
                <Label>Basic flags (legacy)</Label>
                <p className="text-meta text-fg-tertiary -mt-1">
                  Coarse on/off flags stored on the agent record. Per-customer
                  feature switches (such as <code className="font-mono text-fg-tertiary">cap.refunds</code>) are
                  managed separately in{" "}
                  <Link
                    href={`/workspaces/${wsId}/projects/${pId}/capabilities`}
                    data-testid="basic-flags-capabilities-link"
                    className="underline underline-offset-[3px] decoration-border hover:text-foreground"
                  >
                    Capabilities
                  </Link>
                  ; ticking a box here never changes those.
                </p>
                <div className="grid grid-cols-2 gap-x-4 gap-y-2 pt-1">
                  {CAPABILITY_FIELDS.map(({ key, label, hint }) => (
                    <label
                      key={key as string}
                      className="flex items-start gap-2 cursor-pointer group"
                      title={hint}
                    >
                      <input
                        type="checkbox"
                        checked={capabilities[key] === true}
                        onChange={() => toggleCapability(key)}
                        className="mt-0.5 size-4 rounded border-border/55 cursor-pointer accent-foreground"
                      />
                      <span className="text-body text-fg-secondary group-hover:text-foreground transition-colors">
                        {label}
                      </span>
                    </label>
                  ))}
                </div>
              </div>

              <FormField
                label="Declared Tools"
                hint="Flat list of tool names the agent intends to call."
              >
                <TagInput value={declaredTools} onChange={(v) => setValue("declared_tools", v, { shouldDirty: true })} placeholder="Add tool name, press Enter" />
              </FormField>

              <FormField
                label="Data Classes"
                hint={
                  <>
                    Classifications the agent is cleared to handle (e.g. <code className="font-mono text-fg-tertiary">pii</code>, <code className="font-mono text-fg-tertiary">internal</code>). Stamped on the session JWT.
                  </>
                }
              >
                <TagInput value={dataClasses} onChange={(v) => setValue("data_classes", v, { shouldDirty: true })} placeholder="Add data class, press Enter" />
              </FormField>
            </section>

            {/* ── Integrations ──────────────────────────────────────────── */}
            <section className="space-y-3">
              <h3 className="text-meta font-mono text-fg-secondary">
                Integrations
              </h3>
              {/* MCP servers — additive list. Each entry stores a server row
                  that the gateway resolves declared_tools against in
                  LocalDevice mode and that surfaces in the agent's MCP
                  accordion. Empty rows are dropped on save. */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label>MCP Servers</Label>
                  <button
                    type="button"
                    onClick={addMcpServer}
                    className="text-meta flex items-center gap-1 px-2 py-1 rounded-md text-fg-tertiary hover:text-foreground hover:bg-muted/15 transition-all"
                  >
                    <Plus className="h-3 w-3" /> Add server
                  </button>
                </div>
                {mcpServers.length === 0 && (
                  <p className="text-meta text-fg-tertiary">
                    No MCP servers declared. Click &quot;Add server&quot; to attach one.
                  </p>
                )}
                <div className="space-y-2">
                  {mcpServers.map((s, i) => (
                    <div
                      key={i}
                      className="rounded-md border border-border/35 bg-muted/5 p-3 space-y-2"
                    >
                      <div className="flex items-start gap-2">
                        <div className="flex-1 grid grid-cols-2 gap-2">
                          <div className="relative">
                            {/* Brand-icon prefix: detects known providers from
                                the server_name (github, slack, notion, ...) and
                                renders the brand mark inside the input. */}
                            {s.server_name && (
                              <span className="absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none">
                                <BrandIcon name={s.server_name} url={s.upstream} size={14} className="shrink-0 text-fg-secondary" />
                              </span>
                            )}
                            <Input
                              value={s.server_name}
                              onChange={(e) => patchMcpServer(i, { server_name: e.target.value })}
                              placeholder="server name"
                              className={s.server_name ? "text-body pl-8" : "text-body"}
                            />
                          </div>
                          <Select
                            value={s.transport}
                            onValueChange={(v) => patchMcpServer(i, { transport: v ?? "stdio" })}
                          >
                            <SelectTrigger className="text-body"><SelectValue /></SelectTrigger>
                            <SelectContent>
                              {MCP_TRANSPORTS.map(t => (
                                <SelectItem key={t} value={t}>
                                  <span className="inline-flex items-center gap-2">
                                    <BrandIcon name={t} size={12} className="shrink-0 text-fg-secondary" />
                                    {t}
                                  </span>
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                        <button
                          type="button"
                          onClick={() => removeMcpServer(i)}
                          className="size-9 shrink-0 flex items-center justify-center rounded-md text-fg-tertiary hover:text-destructive hover:bg-destructive/10 transition-all"
                          title="Remove server"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                      <Input
                        value={s.upstream}
                        onChange={(e) => patchMcpServer(i, { upstream: e.target.value })}
                        placeholder="upstream URL or stdio command"
                        className="text-body"
                      />
                      <TagInput
                        value={s.tools}
                        onChange={(tools) => patchMcpServer(i, { tools })}
                        placeholder="tool name, press Enter"
                      />
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </div>

          <SheetFooter className="gap-2 pt-2 border-t border-border/30">
            <FormActions
              onCancel={() => setOpen(false)}
              pending={update.isPending}
              submitDisabled={!isDirty}
              submitTitle="No changes to save"
              submitTestId="edit-agent-save"
            />
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  )
}
