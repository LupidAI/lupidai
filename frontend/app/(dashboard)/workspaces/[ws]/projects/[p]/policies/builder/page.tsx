"use client"
/**
 * Visual policy builder.
 *
 * Lets a non-coder admin compose a Cedar policy by adding typed rules in a
 * form, watching the compiled Cedar update live on the right, and running
 * quick simulations against the in-flight draft before applying.
 *
 * Apply writes the policy via `POST /policies/declarative/:agent_id`, which
 * recompiles server-side and overwrites any existing `.cedar` file. The
 * client-side Cedar preview is advisory — on Apply we replace the preview
 * with the server's authoritative output.
 *
 * Notable choices:
 *   - Up/down reorder buttons instead of drag-to-reorder (no dnd lib).
 *   - Simulator runs locally against the draft spec (the server simulator
 *     only knows about the on-disk policy, which may lag the draft).
 *   - HITL advice, whenContext, and roles are out of scope for this pass —
 *     the SDK `PolicyBuilder` still covers those for power-user callers.
 */

import { useState, useMemo, useCallback, useEffect, useRef } from "react"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { z } from "zod"
import {
  ArrowLeft, Plus, Save, AlertCircle, Loader2, CheckCircle2,
  Pencil, Upload, ChevronDown, Sparkles, KeyRound, Send, SquareTerminal,
  ShieldCheck, Laptop, UserCheck, ToggleRight, Ban, ShieldAlert, X,
} from "lucide-react"
import {
  PolicyCanvas, DEFAULT_TEMPLATES, CATEGORY_COLOR, CATEGORY_LABEL,
  type CanvasTemplate, type PrimitiveKind, type RawBlock, type TemplateCategory,
} from "@/components/policy-canvas"
import { AgentChip } from "@/components/agent-chip"
import { useProjectContext } from "@/contexts/project-context"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { TooltipProvider } from "@/components/ui/tooltip"
import { PermissionGate } from "@/components/permission-gate"
import { PageContainer } from "@/components/page-container"
import { intentClasses } from "@/lib/status"
import { api } from "@/lib/api"
import type {
  CapabilityNode,
  DeclarativePolicySpec,
  DeclarativeRule,
  DeclarativeUserCondition,
  DeclarativeHttpMethod,
  DeclarativeUserTrust,
} from "@/lib/types"
import { compileClientSide, simulateLocally } from "@/lib/policy-dsl"
import { cedarLikeError } from "@/lib/cedar-like"
import { policyAgentIdsFrom, resolveEnforcedAgent } from "@/lib/enforced-agent"
import {
  POLICY_TEMPLATES,
  findTemplate,
  type PolicyTemplate,
  type PolicyTemplateParams,
} from "@/lib/policy-templates"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"

// OPEN-47 — the applied-live envelope carries the server-authoritative Cedar in
// `compiled_cedar`. Parse it instead of an unchecked cast so a shape drift fails
// the safeParse (→ null → client-side fallback) rather than crashing at runtime.
const compiledCedarSchema = z.object({ compiled_cedar: z.string() }).passthrough()

// ─── Types ──────────────────────────────────────────────────────────────────

type RuleKind = "http" | "mcp_tool" | "all_actions"
type UserConditionKind = "none" | "email_like" | "attribute_equals" | "trust_equals"

interface DraftRule {
  kind: RuleKind
  permit: boolean
  // HTTP
  method: DeclarativeHttpMethod
  host: string
  pathLike: string
  // MCP
  mcpServer: string  // empty = any server
  tool: string
  // User condition
  userConditionKind: UserConditionKind
  emailPattern: string
  attributeKey: string
  attributeValue: string
  trust: DeclarativeUserTrust
  // Escalation & access-gate
  requireApproval: boolean
  approvals: number | ""
  timeoutSeconds: number | ""
  capabilityRequired: string
}

const EMPTY_DRAFT: DraftRule = {
  kind: "http",
  permit: true,
  method: "GET",
  host: "",
  pathLike: "",
  mcpServer: "",
  tool: "",
  userConditionKind: "none",
  emailPattern: "",
  attributeKey: "role",
  attributeValue: "",
  trust: "verified",
  requireApproval: false,
  approvals: "",
  timeoutSeconds: "",
  capabilityRequired: "",
}

// ─── Conversion ─────────────────────────────────────────────────────────────

// Shared escalation / access-gate fields lifted off the draft. HITL is only
// emitted on forbid rules; the approvals/timeout sub-fields are dropped when
// they're blank so the compiler emits bare `require_hitl`.
function escalationFields(d: DraftRule): {
  require_approval?: boolean
  approval_config?: { required_approvals?: number; timeout_seconds?: number }
  capability_required?: string | null
} {
  const out: {
    require_approval?: boolean
    approval_config?: { required_approvals?: number; timeout_seconds?: number }
    capability_required?: string | null
  } = {}
  if (d.requireApproval && !d.permit) {
    out.require_approval = true
    const cfg: { required_approvals?: number; timeout_seconds?: number } = {}
    if (d.approvals !== "") cfg.required_approvals = d.approvals
    if (d.timeoutSeconds !== "") cfg.timeout_seconds = d.timeoutSeconds
    if (cfg.required_approvals != null || cfg.timeout_seconds != null) {
      out.approval_config = cfg
    }
  }
  const cap = d.capabilityRequired.trim()
  out.capability_required = cap ? cap : null
  return out
}

function draftToRule(d: DraftRule): DeclarativeRule {
  const whenUser: DeclarativeUserCondition | null =
    d.userConditionKind === "email_like"
      ? { kind: "email_like", pattern: d.emailPattern }
      : d.userConditionKind === "attribute_equals"
      ? { kind: "attribute_equals", key: d.attributeKey, value: d.attributeValue }
      : d.userConditionKind === "trust_equals"
      ? { kind: "trust_equals", trust: d.trust }
      : null

  const esc = escalationFields(d)

  if (d.kind === "http") {
    return {
      kind: "http",
      permit: d.permit,
      method: d.method,
      host: d.host,
      path_like: d.pathLike ? d.pathLike : null,
      when_user: whenUser,
      ...esc,
    }
  }
  if (d.kind === "mcp_tool") {
    return {
      kind: "mcp_tool",
      permit: d.permit,
      server: d.mcpServer ? d.mcpServer : null,
      tool: d.tool,
      when_user: whenUser,
      ...esc,
    }
  }
  return { kind: "all_actions", permit: d.permit, when_user: whenUser, ...esc }
}

function ruleToDraft(r: DeclarativeRule): DraftRule {
  const base: DraftRule = { ...EMPTY_DRAFT, kind: r.kind, permit: r.permit }
  if (r.when_user) {
    if (r.when_user.kind === "email_like") {
      base.userConditionKind = "email_like"
      base.emailPattern = r.when_user.pattern
    } else if (r.when_user.kind === "attribute_equals") {
      base.userConditionKind = "attribute_equals"
      base.attributeKey = r.when_user.key
      base.attributeValue = r.when_user.value
    } else {
      base.userConditionKind = "trust_equals"
      base.trust = r.when_user.trust
    }
  }
  if (r.kind === "http") {
    base.method = r.method
    base.host = r.host
    base.pathLike = r.path_like ?? ""
  } else if (r.kind === "mcp_tool") {
    base.mcpServer = r.server ?? ""
    base.tool = r.tool
  }
  // Escalation & access-gate round-trip (present on every variant).
  base.requireApproval = r.require_approval === true
  base.approvals = r.approval_config?.required_approvals ?? ""
  base.timeoutSeconds = r.approval_config?.timeout_seconds ?? ""
  base.capabilityRequired = r.capability_required ?? ""
  return base
}

// ─── Rule editor dialog ─────────────────────────────────────────────────────

// Sentinel for the "no capability gate" option in the capability Select —
// SelectItem can't carry an empty-string value (Radix reserves it).
const NO_CAPABILITY = "__none__"

interface RuleEditorProps {
  open: boolean
  initial: DraftRule
  mcpServerNames: string[]
  // POLR-7 — the capability gate is registry-backed: a rule can only reference
  // a real capability id (typo-free), not freeform text.
  capabilityOptions: CapabilityNode[]
  capabilitiesLoading: boolean
  onSave: (draft: DraftRule) => void
  onCancel: () => void
  mode: "add" | "edit"
}

function LikeError({ message, testId }: { message: string | null; testId: string }) {
  if (!message) return null
  return (
    <p role="alert" className="text-body text-destructive" data-testid={testId}>
      {message}
    </p>
  )
}

function RuleEditor({
  open,
  initial,
  mcpServerNames,
  capabilityOptions,
  capabilitiesLoading,
  onSave,
  onCancel,
  mode,
}: RuleEditorProps) {
  const [draft, setDraft] = useState<DraftRule>(initial)

  useEffect(() => {
    if (open) setDraft(initial)
  }, [open, initial])

  const update = <K extends keyof DraftRule>(key: K, value: DraftRule[K]) => {
    setDraft((prev) => ({ ...prev, [key]: value }))
  }

  // R95-7 — `like` inputs are validated: Cedar `like` supports only `*`,
  // so a regex pattern would compile to a rule that matches nothing.
  const likeErrors = useMemo(() => {
    const http = draft.kind === "http"
    return {
      host: http && draft.host.trim() !== "*" ? cedarLikeError(draft.host.trim()) : null,
      path: http ? cedarLikeError(draft.pathLike) : null,
      email: draft.userConditionKind === "email_like" ? cedarLikeError(draft.emailPattern) : null,
    }
  }, [draft.kind, draft.host, draft.pathLike, draft.userConditionKind, draft.emailPattern])

  const canSave = useMemo(() => {
    if (likeErrors.host || likeErrors.path || likeErrors.email) return false
    if (draft.kind === "http" && !draft.host.trim()) return false
    if (draft.kind === "mcp_tool" && !draft.tool.trim()) return false
    if (draft.userConditionKind === "email_like" && !draft.emailPattern.trim()) return false
    if (draft.userConditionKind === "attribute_equals") {
      if (!draft.attributeKey.trim() || !draft.attributeValue.trim()) return false
    }
    // HITL escalation is only valid on a forbid rule.
    if (draft.requireApproval && draft.permit) return false
    return true
  }, [draft, likeErrors])

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) onCancel() }}>
      <DialogContent className="sm:max-w-[560px]">
        <DialogHeader>
          <DialogTitle>{mode === "add" ? "Compose a rule" : "Update this rule"}</DialogTitle>
          <DialogDescription>
            One policy statement: principal action resource.  Rule order matters — forbid always wins over permit, regardless of position.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          {/* Effect + Kind row */}
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label className="text-xs">Effect</Label>
              <div className="flex rounded-md border border-border/50 overflow-hidden h-9">
                {(["permit", "forbid"] as const).map((v) => {
                  const active = draft.permit === (v === "permit")
                  return (
                    <button
                      key={v}
                      type="button"
                      onClick={() => update("permit", v === "permit")}
                      className={[
                        "flex-1 text-xs capitalize transition-colors cursor-pointer",
                        active
                          ? v === "permit"
                            ? "bg-green-400/10 text-emerald-700 dark:text-emerald-400 font-medium"
                            : "bg-red-400/10 text-rose-700 dark:text-rose-400 font-medium"
                          : "text-muted-foreground hover:text-foreground hover:bg-muted/40",
                      ].join(" ")}
                    >
                      {v}
                    </button>
                  )
                })}
              </div>
            </div>

            <div className="space-y-1.5">
              <Label className="text-xs">Rule kind</Label>
              <Select
                value={draft.kind}
                onValueChange={(v) => { if (v) update("kind", v as RuleKind) }}
              >
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue>
                    {(v) =>
                      v === "http" ? "HTTP outbound"
                        : v === "mcp_tool" ? "MCP tool call"
                        : v === "all_actions" ? "Any action (god-mode)"
                        : null
                    }
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="http">HTTP outbound</SelectItem>
                  <SelectItem value="mcp_tool">MCP tool call</SelectItem>
                  <SelectItem value="all_actions">Any action (god-mode)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* HTTP-specific */}
          {draft.kind === "http" && (
            <>
              <div className="grid grid-cols-[120px_1fr] gap-3">
                <div className="space-y-1.5">
                  <Label className="text-xs">Method</Label>
                  <Select
                    value={draft.method}
                    onValueChange={(v) => { if (v) update("method", v as DeclarativeHttpMethod) }}
                  >
                    <SelectTrigger className="h-9 text-xs font-mono">
                      <SelectValue>{(v) => (v === "*" ? "* (any)" : String(v))}</SelectValue>
                    </SelectTrigger>
                    <SelectContent>
                      {(["GET", "POST", "PUT", "DELETE", "PATCH", "*"] as const).map((m) => (
                        <SelectItem key={m} value={m} className="font-mono text-xs">
                          {m === "*" ? "* (any)" : m}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label className="text-xs">Host</Label>
                  <Input
                    list="builder-hosts"
                    value={draft.host}
                    onChange={(e) => update("host", e.target.value)}
                    placeholder='api.example.com  or  "*" for any'
                    className="h-9 text-xs font-mono"
                    aria-invalid={likeErrors.host ? true : undefined}
                    data-testid="builder-host-input"
                  />
                  <LikeError message={likeErrors.host} testId="builder-host-error" />
                  <datalist id="builder-hosts">
                    {mcpServerNames.map((n) => <option key={n} value={n} />)}
                    <option value="*" />
                  </datalist>
                </div>
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs">Path glob <span className="text-muted-foreground">(optional)</span></Label>
                <Input
                  value={draft.pathLike}
                  onChange={(e) => update("pathLike", e.target.value)}
                  placeholder="/orders/*"
                  className="h-9 text-xs font-mono"
                  aria-invalid={likeErrors.path ? true : undefined}
                  data-testid="builder-path-input"
                />
                <LikeError message={likeErrors.path} testId="builder-path-error" />
                <p className="text-body text-muted-foreground">
                  <code>like</code> pattern — <code>*</code> matches any run of characters.
                  Not a regex: <code>( ) [ ] + ? ^ $ |</code> are not supported.
                </p>
              </div>
            </>
          )}

          {/* MCP-specific */}
          {draft.kind === "mcp_tool" && (
            <>
              <div className="space-y-1.5">
                <Label className="text-xs">MCP server <span className="text-muted-foreground">(leave blank = any)</span></Label>
                <Select
                  value={draft.mcpServer || "__any__"}
                  onValueChange={(v) => { if (v) update("mcpServer", v === "__any__" ? "" : v) }}
                >
                  <SelectTrigger className="h-9 text-xs">
                    <SelectValue>{(v) => (v === "__any__" ? "any server" : String(v))}</SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__any__" className="text-xs italic">any server</SelectItem>
                    {mcpServerNames.map((n) => (
                      <SelectItem key={n} value={n} className="text-xs font-mono">{n}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs">Tool name</Label>
                <Input
                  value={draft.tool}
                  onChange={(e) => update("tool", e.target.value)}
                  placeholder='send_email  or  "*" for any'
                  className="h-9 text-xs font-mono"
                />
              </div>
            </>
          )}

          {/* User condition */}
          <div className="space-y-1.5">
            <Label className="text-xs">User condition</Label>
            <Select
              value={draft.userConditionKind}
              onValueChange={(v) => { if (v) update("userConditionKind", v as UserConditionKind) }}
            >
              <SelectTrigger className="h-9 text-xs">
                <SelectValue>
                  {(v) =>
                    v === "none" ? "None — match regardless of user"
                      : v === "email_like" ? "Email matches pattern"
                      : v === "attribute_equals" ? "Attribute equals value"
                      : v === "trust_equals" ? "Trust level equals"
                      : null
                  }
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">None — match regardless of user</SelectItem>
                <SelectItem value="email_like">Email matches pattern</SelectItem>
                <SelectItem value="attribute_equals">Attribute equals value</SelectItem>
                <SelectItem value="trust_equals">Trust level equals</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {draft.userConditionKind === "email_like" && (
            <div className="space-y-1.5">
              <Label className="text-xs">Email pattern</Label>
              <Input
                value={draft.emailPattern}
                onChange={(e) => update("emailPattern", e.target.value)}
                placeholder="*@example.com"
                className="h-9 text-xs font-mono"
                aria-invalid={likeErrors.email ? true : undefined}
                data-testid="builder-email-input"
              />
              <LikeError message={likeErrors.email} testId="builder-email-error" />
            </div>
          )}

          {draft.userConditionKind === "attribute_equals" && (
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label className="text-xs">Attribute key</Label>
                <Input
                  value={draft.attributeKey}
                  onChange={(e) => update("attributeKey", e.target.value)}
                  placeholder="role"
                  className="h-9 text-xs font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs">Attribute value</Label>
                <Input
                  value={draft.attributeValue}
                  onChange={(e) => update("attributeValue", e.target.value)}
                  placeholder="admin"
                  className="h-9 text-xs font-mono"
                />
              </div>
            </div>
          )}

          {draft.userConditionKind === "trust_equals" && (
            <div className="space-y-1.5">
              <Label className="text-xs">Trust level</Label>
              <Select
                value={draft.trust}
                onValueChange={(v) => { if (v) update("trust", v as DeclarativeUserTrust) }}
              >
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue>{(v) => String(v)}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="trusted">trusted</SelectItem>
                  <SelectItem value="verified">verified</SelectItem>
                  <SelectItem value="service">service</SelectItem>
                </SelectContent>
              </Select>
            </div>
          )}

          {/* ─── Escalation & access-gate ─── */}
          <div className="space-y-3 pt-2 border-t border-border/40">
            <Label className="text-xs font-medium text-fg-secondary">
              Escalation and access gate
            </Label>

            {/* HITL toggle — only valid on forbid rules. */}
            <div className="flex items-center gap-3">
              <Switch
                id="require-approval"
                checked={draft.requireApproval}
                disabled={draft.permit}
                onCheckedChange={(v) => {
                  update("requireApproval", v)
                  if (!v) {
                    update("approvals", "")
                    update("timeoutSeconds", "")
                  }
                }}
                data-testid="hitl-require-approval-switch"
              />
              <Label htmlFor="require-approval" className="text-xs cursor-pointer">
                Require approval before this runs
              </Label>
              {draft.permit && (
                <span className="text-xs text-muted-foreground italic">
                  only on forbid rules
                </span>
              )}
            </div>

            {draft.requireApproval && draft.permit && (
              <p className="text-body text-rose-700 dark:text-rose-400 flex items-center gap-1.5 pl-8">
                <AlertCircle className="h-3 w-3 shrink-0" />
                Approval can only be required on a block (forbid) rule.
              </p>
            )}

            {draft.requireApproval && !draft.permit && (
              <div className="grid grid-cols-2 gap-3 pl-8">
                <div className="space-y-1.5">
                  <Label className="text-xs">Required approvals</Label>
                  <Input
                    type="number"
                    min={1}
                    max={10}
                    value={draft.approvals}
                    onChange={(e) =>
                      update("approvals", e.target.value === "" ? "" : Number(e.target.value))
                    }
                    placeholder="1 (default)"
                    className="h-9 text-xs"
                    data-testid="hitl-approvals-input"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-xs">Timeout (seconds)</Label>
                  <Input
                    type="number"
                    min={10}
                    max={86400}
                    value={draft.timeoutSeconds}
                    onChange={(e) =>
                      update("timeoutSeconds", e.target.value === "" ? "" : Number(e.target.value))
                    }
                    placeholder="60 (default)"
                    className="h-9 text-xs"
                    data-testid="hitl-timeout-input"
                  />
                </div>
              </div>
            )}

            {/* Capability gate — registry-backed Select (POLR-7). A rule can
                only reference a real capability id, so a typo can never yield a
                rule that silently never fires. */}
            <div className="space-y-1.5">
              <Label className="text-xs">
                Required capability <span className="text-muted-foreground">(optional)</span>
              </Label>
              <Select
                value={draft.capabilityRequired === "" ? NO_CAPABILITY : draft.capabilityRequired}
                onValueChange={(v) => {
                  if (!v) return
                  update("capabilityRequired", v === NO_CAPABILITY ? "" : v)
                }}
                disabled={capabilitiesLoading}
              >
                <SelectTrigger className="h-9 text-xs font-mono" data-testid="policy-capability-select">
                  <SelectValue>
                    {(v) => {
                      if (v === NO_CAPABILITY || v == null || v === "") {
                        return capabilitiesLoading ? "loading registry…" : "none — no capability gate"
                      }
                      const node = capabilityOptions.find((c) => c.id === String(v))
                      return node?.display ? `${node.display} · ${node.id}` : String(v)
                    }}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={NO_CAPABILITY} className="text-xs italic">
                    none — no capability gate
                  </SelectItem>
                  {capabilityOptions.map((c) => (
                    <SelectItem key={c.id} value={c.id} className="text-xs">
                      <span className="font-mono">{c.id}</span>
                      {c.display && (
                        <span className="text-muted-foreground"> — {c.display}</span>
                      )}
                    </SelectItem>
                  ))}
                  {/* Preserve an existing override whose id is no longer in the
                      live catalog so editing a bound rule doesn't silently drop it. */}
                  {draft.capabilityRequired !== "" &&
                    !capabilityOptions.some((c) => c.id === draft.capabilityRequired) && (
                      <SelectItem value={draft.capabilityRequired} className="text-xs">
                        <span className="font-mono">{draft.capabilityRequired}</span>
                        <span className="text-muted-foreground"> — (not in registry)</span>
                      </SelectItem>
                    )}
                </SelectContent>
              </Select>
              <p className="text-body text-muted-foreground">
                Agent must hold this capability id (from the capability
                registry). Emits{" "}
                <code>principal.capabilities.contains(&quot;...&quot;)</code> in Cedar.
              </p>
            </div>
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" size="sm" onClick={onCancel}>Discard</Button>
          <Button size="sm" onClick={() => onSave(draft)} disabled={!canSave}>
            {mode === "add" ? "Add rule" : "Save changes"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Swagger import dialog ──────────────────────────────────────────────────

interface SwaggerImportDialogProps {
  open: boolean
  agentId: string
  wsId: string
  pId: string
  onCancel: () => void
  onImported: (rules: DeclarativeRule[], endpointCount: number) => void
}

function SwaggerImportDialog({
  open,
  agentId,
  wsId,
  pId,
  onCancel,
  onImported,
}: SwaggerImportDialogProps) {
  const [mode, setMode] = useState<"url" | "paste" | "file">("url")
  const [specUrl, setSpecUrl] = useState("")
  const [specText, setSpecText] = useState("")
  const [hostOverride, setHostOverride] = useState("")
  const [defaultEffect, setDefaultEffect] = useState<"permit" | "forbid">("permit")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reset = useCallback(() => {
    setSpecUrl("")
    setSpecText("")
    setHostOverride("")
    setDefaultEffect("permit")
    setError(null)
    setBusy(false)
  }, [])

  useEffect(() => {
    if (!open) reset()
  }, [open, reset])

  function handleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]
    if (!f) return
    if (f.size > 2 * 1024 * 1024) {
      setError("File too large (max 2 MiB)")
      return
    }
    setError(null)
    f.text().then((text) => {
      setSpecText(text)
      setMode("paste") // File becomes a paste-style body on the wire.
    })
  }

  async function runImport() {
    setError(null)
    setBusy(true)
    try {
      const body: {
        agent_id: string
        spec?: string
        spec_url?: string
        host_override?: string
        default_effect: "permit" | "forbid"
        dry_run: boolean
      } = {
        agent_id: agentId,
        default_effect: defaultEffect,
        dry_run: true, // Preview only — Apply still goes through applyDeclarative.
      }
      if (hostOverride.trim()) body.host_override = hostOverride.trim()
      if (mode === "url") {
        if (!specUrl.trim()) {
          setError("Enter a spec URL")
          setBusy(false)
          return
        }
        body.spec_url = specUrl.trim()
      } else {
        if (!specText.trim()) {
          setError("Paste or upload an OpenAPI spec")
          setBusy(false)
          return
        }
        body.spec = specText
      }
      const resp = await api.policies.importOpenApi(wsId, pId, body)
      toast.success(
        `Imported ${resp.endpoint_count} endpoint${resp.endpoint_count === 1 ? "" : "s"} → ${resp.rules.length} rule${resp.rules.length === 1 ? "" : "s"}`,
      )
      onImported(resp.rules, resp.endpoint_count)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v && !busy) onCancel() }}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Import from Swagger</DialogTitle>
          <DialogDescription>
            Generate declarative rules from an OpenAPI 3.x / Swagger 2.0 spec.
            Paths are grouped by two-segment prefix (≥3 endpoints collapse to
            one rule). Preview runs with <code>dry_run=true</code>; rules merge
            into the draft list where you can edit or delete before Apply.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="flex gap-2 text-xs">
            <Button
              variant={mode === "url" ? "default" : "outline"}
              size="sm"
              onClick={() => setMode("url")}
            >URL</Button>
            <Button
              variant={mode === "paste" ? "default" : "outline"}
              size="sm"
              onClick={() => setMode("paste")}
            >Paste</Button>
            <Button
              variant={mode === "file" ? "default" : "outline"}
              size="sm"
              onClick={() => setMode("file")}
            >Upload file</Button>
          </div>

          {mode === "url" && (
            <div className="space-y-1">
              <Label className="text-xs">Spec URL</Label>
              <Input
                value={specUrl}
                onChange={(e) => setSpecUrl(e.target.value)}
                placeholder="https://api.example.com/openapi.json"
              />
              <p className="text-body text-muted-foreground">
                Server fetches the URL (10 s timeout, 2 MiB max, localhost/loopback refused).
              </p>
            </div>
          )}

          {mode === "paste" && (
            <div className="space-y-1">
              <Label className="text-xs">Spec (JSON or YAML)</Label>
              <Textarea
                value={specText}
                onChange={(e) => setSpecText(e.target.value)}
                rows={8}
                className="font-mono text-body"
              />
            </div>
          )}

          {mode === "file" && (
            <div className="space-y-1">
              <Label className="text-xs">Upload .json / .yaml</Label>
              <Input
                type="file"
                accept=".json,.yaml,.yml,application/json,text/yaml"
                onChange={handleFile}
              />
              {specText && (
                <p className="text-body text-muted-foreground">
                  Loaded {specText.length} chars.
                </p>
              )}
            </div>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label className="text-xs">Host override (optional)</Label>
              <Input
                value={hostOverride}
                onChange={(e) => setHostOverride(e.target.value)}
                placeholder="api.example.com"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">Default effect</Label>
              <Select
                value={defaultEffect}
                onValueChange={(v) => { if (v) setDefaultEffect(v as "permit" | "forbid") }}
              >
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue>
                    {(v) => (v === "forbid" ? "forbid" : "permit")}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="permit">permit</SelectItem>
                  <SelectItem value="forbid">forbid</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {error && (
            <div className="text-xs text-rose-700 dark:text-rose-400 flex items-start gap-1.5">
              <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel} disabled={busy}>Discard</Button>
          <Button onClick={runImport} disabled={busy} className="gap-1.5">
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
            Preview import
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─── Templates gallery ───────────────────────────────────────────────────────
//
// UX-42 — ONE place for every ready-made policy: the parameterised templates
// (`lib/policy-templates.ts`, a short form before adding) and the canvas
// templates (`DEFAULT_TEMPLATES`, added in one click; raw-Cedar ones become
// a raw block). Replaces the old template dropdown + the toolbox list.

type GalleryIcon = typeof Sparkles

const CATEGORY_ICON: Record<TemplateCategory, GalleryIcon> = {
  secrets: KeyRound,
  exfiltration: Send,
  evasion: SquareTerminal,
  "least-privilege": ShieldCheck,
  starter: Sparkles,
  endpoint: Laptop,
}

const GUIDED_ICON: Record<string, GalleryIcon> = {
  "require-hitl-tool": UserCheck,
  "allow-capability-scope": ToggleRight,
  "deny-tool": Ban,
  "forbid-action-hitl": ShieldAlert,
}

/** Plain one-sentence blurbs for the guided templates (the library's own
 *  descriptions mention the Cedar they emit, which is noise here). */
const GUIDED_BLURB: Record<string, string> = {
  "require-hitl-tool": "Pauses a chosen MCP tool call until a person approves it.",
  "allow-capability-scope": "Allows the agent to act only while it holds a capability, optionally for one trust level.",
  "deny-tool": "Blocks a chosen MCP tool call outright.",
  "forbid-action-hitl": "Pauses a chosen kind of HTTP request until a person approves it.",
}

/** Console-facing names for the guided templates. The library names are
 *  engineering shorthand ("… with HITL", "Forbid …"); the glossary (plan
 *  §4) wants "Require approval" / "Block" and never "HITL" as a label. */
const GUIDED_NAME: Record<string, string> = {
  "require-hitl-tool": "Require approval for a tool",
  "allow-capability-scope": "Allow a capability for a scope",
  "deny-tool": "Block a tool",
  "forbid-action-hitl": "Require approval for an HTTP request",
}

const GALLERY_TEMPLATE_COUNT = POLICY_TEMPLATES.length + DEFAULT_TEMPLATES.length

interface TemplateGalleryProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Pre-select a guided template (from `?template=<id>`). */
  initialTemplateId: string | null
  isEndpointProject: boolean
  capabilityOptions: CapabilityNode[]
  capabilitiesLoading: boolean
  onAddRules: (rules: DeclarativeRule[], label: string) => void
  onAddRawTemplate: (t: CanvasTemplate) => void
}

function TemplateGallery({
  open,
  onOpenChange,
  initialTemplateId,
  isEndpointProject,
  capabilityOptions,
  capabilitiesLoading,
  onAddRules,
  onAddRawTemplate,
}: TemplateGalleryProps) {
  const [templateId, setTemplateId] = useState<string>("")
  const [params, setParams] = useState<PolicyTemplateParams>({})

  useEffect(() => {
    if (open) {
      setTemplateId(initialTemplateId && findTemplate(initialTemplateId) ? initialTemplateId : "")
      setParams({})
    }
  }, [open, initialTemplateId])

  const template: PolicyTemplate | undefined = useMemo(
    () => (templateId ? findTemplate(templateId) : undefined),
    [templateId],
  )

  const setParam = (key: string, value: string) =>
    setParams((prev) => ({ ...prev, [key]: value }))

  // A template is ready to apply once every non-optional param is filled.
  const canApply = useMemo(() => {
    if (!template) return false
    return template.params.every(
      (p) => p.optional || (params[p.key] ?? "").trim() !== "",
    )
  }, [template, params])

  const applyTemplate = () => {
    if (!template || !canApply) return
    onAddRules(template.build(params), GUIDED_NAME[template.id] ?? template.name)
    setTemplateId("")
    setParams({})
    onOpenChange(false)
  }

  // Endpoint projects see the device templates first; SDK projects last.
  const canvasTemplates = useMemo(() => {
    const endpoint = DEFAULT_TEMPLATES.filter((t) => t.category === "endpoint")
    const rest = DEFAULT_TEMPLATES.filter((t) => t.category !== "endpoint")
    return isEndpointProject ? [...endpoint, ...rest] : [...rest, ...endpoint]
  }, [isEndpointProject])

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl max-h-[85vh] overflow-y-auto" data-testid="policy-template-gallery">
        <DialogHeader>
          <DialogTitle>Templates</DialogTitle>
          <DialogDescription>
            Ready-made policies. Guided templates ask for a few details first; the
            others are added to the canvas in one click, where you can still edit
            or remove every rule.
          </DialogDescription>
        </DialogHeader>

        {template ? (
          <div className="space-y-4" data-testid="policy-template-form">
            <button
              type="button"
              onClick={() => { setTemplateId(""); setParams({}) }}
              className="inline-flex items-center gap-1 text-meta text-fg-secondary hover:text-foreground"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden />
              All templates
            </button>
            <div>
              <h3 className="text-subhead font-medium text-foreground">{GUIDED_NAME[template.id] ?? template.name}</h3>
              <p className="text-body text-fg-secondary">{GUIDED_BLURB[template.id] ?? template.description}</p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {template.params.map((p) => (
                <div key={p.key} className="space-y-1.5">
                  <Label className="text-xs">
                    {p.label}
                    {p.optional && (
                      <span className="text-muted-foreground"> (optional)</span>
                    )}
                  </Label>
                  {p.kind === "capability" ? (
                    <Select
                      value={params[p.key] || undefined}
                      onValueChange={(v) => { if (v) setParam(p.key, v) }}
                      disabled={capabilitiesLoading}
                    >
                      <SelectTrigger
                        className="h-9 text-xs font-mono"
                        data-testid="policy-template-capability-select"
                      >
                        <SelectValue placeholder={capabilitiesLoading ? "Loading capabilities…" : "Select a capability…"}>
                          {(v) => {
                            const node = capabilityOptions.find((c) => c.id === String(v))
                            return node?.display ? `${node.display} · ${node.id}` : String(v)
                          }}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        {capabilityOptions.map((c) => (
                          <SelectItem key={c.id} value={c.id} className="text-xs">
                            <span className="font-mono">{c.id}</span>
                            {c.display && (
                              <span className="text-muted-foreground"> — {c.display}</span>
                            )}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : p.kind === "trust" ? (
                    <Select value={params[p.key] || undefined} onValueChange={(v) => { if (v) setParam(p.key, v) }}>
                      <SelectTrigger className="h-9 text-xs">
                        <SelectValue placeholder="Any trust level">{(v) => String(v)}</SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="trusted" className="text-xs">trusted</SelectItem>
                        <SelectItem value="verified" className="text-xs">verified</SelectItem>
                        <SelectItem value="service" className="text-xs">service</SelectItem>
                      </SelectContent>
                    </Select>
                  ) : p.kind === "method" ? (
                    <Select value={params[p.key] || undefined} onValueChange={(v) => { if (v) setParam(p.key, v) }}>
                      <SelectTrigger className="h-9 text-xs font-mono">
                        <SelectValue placeholder="* (any)">
                          {(v) => (v === "*" ? "* (any)" : String(v))}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        {(["GET", "POST", "PUT", "DELETE", "PATCH", "*"] as const).map((m) => (
                          <SelectItem key={m} value={m} className="font-mono text-xs">
                            {m === "*" ? "* (any)" : m}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  ) : (
                    <Input
                      type={p.kind === "approvals" || p.kind === "timeout" ? "number" : "text"}
                      value={params[p.key] ?? ""}
                      onChange={(e) => setParam(p.key, e.target.value)}
                      placeholder={p.placeholder}
                      className="h-9 text-xs font-mono"
                      data-testid={`policy-template-param-${p.key}`}
                    />
                  )}
                </div>
              ))}
            </div>
            <DialogFooter>
              <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>Cancel</Button>
              <Button
                size="sm"
                onClick={applyTemplate}
                disabled={!canApply}
                className="gap-1.5"
                data-testid="policy-template-apply"
              >
                <Plus className="h-3.5 w-3.5" />
                Add to canvas
              </Button>
            </DialogFooter>
          </div>
        ) : (
          <div className="space-y-5">
            <section>
              <h3 className="text-meta font-medium text-fg-secondary mb-2">Guided — a short form first</h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {POLICY_TEMPLATES.map((t) => {
                  const Icon = GUIDED_ICON[t.id] ?? Sparkles
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => { setTemplateId(t.id); setParams({}) }}
                      className="text-left rounded-md border border-border bg-card px-3 py-2.5 hover:bg-muted/30 transition-colors flex items-start gap-3"
                      data-testid={`policy-template-card-${t.id}`}
                    >
                      <span className="mt-0.5 inline-flex size-7 shrink-0 items-center justify-center rounded-md bg-surface-2 text-foreground">
                        <Icon className="size-4" aria-hidden />
                      </span>
                      <span className="min-w-0">
                        <span className="block text-body font-medium text-foreground">{GUIDED_NAME[t.id] ?? t.name}</span>
                        <span className="block text-meta text-fg-secondary leading-snug">
                          {GUIDED_BLURB[t.id] ?? t.description}
                        </span>
                      </span>
                    </button>
                  )
                })}
              </div>
            </section>
            <section>
              <h3 className="text-meta font-medium text-fg-secondary mb-2">One click — added as is, editable afterwards</h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {canvasTemplates.map((t) => {
                  const cat = t.category ?? "starter"
                  const Icon = CATEGORY_ICON[cat]
                  const isRaw = !!t.cedarSource
                  const count = t.rules?.length ?? 0
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => {
                        if (isRaw) onAddRawTemplate(t)
                        else if (t.rules) onAddRules(t.rules, t.name)
                        onOpenChange(false)
                      }}
                      className="text-left rounded-md border border-border bg-card px-3 py-2.5 hover:bg-muted/30 transition-colors flex items-start gap-3"
                      data-testid={`policy-template-card-${t.id}`}
                    >
                      <span
                        className="mt-0.5 inline-flex size-7 shrink-0 items-center justify-center rounded-md"
                        style={{ color: CATEGORY_COLOR[cat], backgroundColor: CATEGORY_COLOR[cat] + "1A" }}
                      >
                        <Icon className="size-4" aria-hidden />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center justify-between gap-2">
                          <span className="block text-body font-medium text-foreground truncate">{t.name}</span>
                          <span className="shrink-0 text-eyebrow text-fg-tertiary">{CATEGORY_LABEL[cat]}</span>
                        </span>
                        <span className="block text-meta text-fg-secondary leading-snug">{t.description}</span>
                        <span className="block text-meta text-fg-tertiary mt-0.5 tabular-nums">
                          {isRaw ? "Adds 1 raw Cedar block" : `Adds ${count} rule${count === 1 ? "" : "s"}`}
                        </span>
                      </span>
                    </button>
                  )
                })}
              </div>
            </section>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

// ─── Page ───────────────────────────────────────────────────────────────────

/**
 * UX-19 — stable fingerprint of the canvas draft: the declarative rules plus
 * the ids of the raw-Cedar blocks. Two drafts with the same key compile to the
 * same Cedar, so a key change is exactly "the draft moved".
 */
function draftKeyOf(rules: DeclarativeRule[], rawBlocks: RawBlock[]): string {
  return JSON.stringify({ rules, raw: rawBlocks.map((b) => b.id) })
}

function PolicyBuilderPageInner({ agentId }: { agentId: string }) {
  const { project } = useProjectContext()
  // R95-8 — target agent defaults to the agent that ENFORCES the policy,
  // resolved exactly like the Policies editor (`lib/enforced-agent.ts`): on
  // an endpoint project that is the device agent (shield-proxy Gate-2
  // principal), not the declared project agent. The operator can still pick
  // another agent; a non-enforcing pick gets a warning.
  const isEndpointProject = project.kind === "endpoint"
  const { data: policiesListData, isLoading: policiesListLoading } = useQuery({
    queryKey: ["project", project.project_id, "policies-list"],
    queryFn: () => api.policies.list(project.workspace_id, project.project_id),
    enabled: isEndpointProject,
  })
  const agentResolution = useMemo(
    () =>
      resolveEnforcedAgent({
        isEndpointProject,
        projectAgentId: agentId,
        policyAgentIds: policyAgentIdsFrom(policiesListData?.policies),
      }),
    [isEndpointProject, agentId, policiesListData],
  )
  const [pickedAgentId, setPickedAgentId] = useState<string | null>(null)
  // Nothing is targeted on an endpoint project until the policy list has
  // loaded, so the project agent never flashes in before the device agent.
  const selectedAgentId =
    pickedAgentId && agentResolution.options.includes(pickedAgentId)
      ? pickedAgentId
      : isEndpointProject && policiesListLoading
        ? ""
        : agentResolution.enforcedAgentId
  const targetsNonEnforcingAgent =
    !!selectedAgentId && selectedAgentId !== agentResolution.enforcedAgentId
  const [rules, setRules] = useState<DeclarativeRule[]>([])
  // Raw-Cedar blocks dropped from endpoint templates (e.g. AWS credentials
  // lockdown).  Coexist with rules on the canvas; on Apply, raw blocks are
  // concatenated with the declarative-compiled output and written via
  // `policies.update` (the raw editor's endpoint) so the server hot-reloads
  // identically.  When zero raw blocks are present, Apply takes the
  // declarative compile path via `applyDeclarative`.
  const [rawBlocks, setRawBlocks] = useState<RawBlock[]>([])
  const [editorOpen, setEditorOpen] = useState(false)
  const [swaggerOpen, setSwaggerOpen] = useState(false)
  const [galleryOpen, setGalleryOpen] = useState(false)
  const [galleryInitialId, setGalleryInitialId] = useState<string | null>(null)

  // UX-31 / UX-42 — deep links. `?requireApproval=1` arms the next forbid
  // rule with "Require approval" pre-checked (the setup path from the
  // Approvals empty state); `?template=<id>` opens the gallery on a guided
  // template or drops a one-click template straight onto the canvas.
  // Outside the app router (unit tests) `useSearchParams()` is null.
  const searchParams = useSearchParams() as ReturnType<typeof useSearchParams> | null
  const requireApprovalParam = searchParams?.get("requireApproval") ?? null
  const templateParam = searchParams?.get("template") ?? null
  const [approvalArmed, setApprovalArmed] = useState(
    () => requireApprovalParam === "1" || requireApprovalParam === "true",
  )
  const templateParamHandledRef = useRef<string | null>(null)
  const [editorMode, setEditorMode] = useState<"add" | "edit">("add")
  const [editorIndex, setEditorIndex] = useState<number | null>(null)
  const [editorInitial, setEditorInitial] = useState<DraftRule>(EMPTY_DRAFT)

  // Simulator state
  const [simAction, setSimAction] = useState("http.get")
  const [simResource, setSimResource] = useState("")
  const [simPath, setSimPath] = useState("")
  const [simMcpServer, setSimMcpServer] = useState("")
  const [simUserTrust, setSimUserTrust] = useState<"" | DeclarativeUserTrust>("")
  const [simUserEmail, setSimUserEmail] = useState("")

  // Server-returned Cedar after Apply (authoritative). UX-19: only reported
  // (`appliedCedar` below) while the draft still matches what was hydrated or
  // last applied, so the canvas never labels a draft "applied" /
  // "authoritative".
  const [lastAppliedCedar, setAppliedCedar] = useState<string | null>(null)
  // Draft fingerprint the current `appliedCedar` corresponds to (set on
  // hydration and on a successful Apply). `null` = nothing hydrated yet.
  const [appliedDraftKey, setAppliedDraftKey] = useState<string | null>(null)
  const [copiedCedar, setCopiedCedar] = useState(false)

  // POLR-7 D2 — template-first is the default surface; raw Cedar is the demoted
  // (but never removed) escape hatch, revealed by an explicit toggle.
  const [rawCedarVisible, setRawCedarVisible] = useState(false)

  // ── Queries ──
  const { data: agentsData } = useQuery({
    queryKey: ["agents", project.workspace_id],
    queryFn: () => api.workspaces.agents.list(project.workspace_id, { limit: 500 }),
  })
  const agents = agentsData?.agents ?? []
  // W5P-T6 — Target-agent picker copy. The name is shown in full (the trigger
  // grows to fit; only a pathologically long name truncates, with the full
  // name on hover); the agent's role is secondary text, never appended to the
  // name where it used to push the name out of a fixed-width native select.
  const targetAgentName = (id: string): string =>
    agents.find((a) => a.agent_id === id)?.name ?? id.slice(0, 8)
  const targetAgentRole = (id: string): string | null =>
    id === agentResolution.deviceAgentId
      ? "Device agent · enforced"
      : id === agentId
        ? "Project agent"
        : null
  const renderTargetAgent = (id: string) => {
    const name = targetAgentName(id)
    const role = targetAgentRole(id)
    return (
      <span className="inline-flex min-w-0 items-baseline gap-2">
        <span className="font-mono truncate max-w-[32rem]" title={name}>
          {name}
        </span>
        {role && <span className="shrink-0 text-fg-tertiary font-sans">{role}</span>}
      </span>
    )
  }

  const { data: mcpServersData } = useQuery({
    queryKey: ["project", project.project_id, "mcp-servers"],
    queryFn: () => api.mcp.servers.list(project.workspace_id, project.project_id),
  })
  const mcpServerNames = useMemo(
    () => (mcpServersData?.servers ?? []).map((s) => s.name),
    [mcpServersData],
  )

  // POLR-7 — the capability registry catalog backs the rule editor's capability
  // Select (no freeform text). The capability routes bind `:agent_name` (NOT the
  // UUID), so resolve the agent's name from its detail record first, then load
  // the no-scope catalog defaults — same hook the Capabilities tab uses.
  const { data: builderAgent } = useQuery({
    queryKey: ["agents", project.workspace_id, project.project_id, selectedAgentId],
    queryFn: () => api.agents.get(project.workspace_id, project.project_id, selectedAgentId),
    enabled: !!selectedAgentId,
  })
  const builderAgentName = builderAgent?.name ?? ""
  const { data: capabilityData, isLoading: capabilitiesLoading } = useQuery({
    queryKey: ["capabilities", project.tenant_id, builderAgentName, "defaults"],
    queryFn: () => api.capabilities.listDefaults(project.tenant_id, builderAgentName),
    enabled: !!builderAgentName,
    retry: false,
    staleTime: 30_000,
  })
  const capabilityOptions = useMemo<CapabilityNode[]>(
    () => capabilityData?.capabilities ?? [],
    [capabilityData],
  )

  // Existing-policy fetch — when an agent is selected we pull whatever is
  // currently bound and surface it on the canvas as a single "Currently bound"
  // raw block.  This prevents accidental overwrites and gives operators
  // instant visibility into what the agent already has.
  const qc = useQueryClient()
  const policyQuery = useQuery({
    queryKey: ["project", project.project_id, "policy", selectedAgentId],
    queryFn: () => api.policies.getForAgent(selectedAgentId),
    enabled: !!selectedAgentId,
    staleTime: 30_000,
    // OPEN-47 — match the policies list-page cadence (page.tsx:217) so the
    // two sibling pages refresh in lockstep instead of relying on staleTime alone.
    refetchInterval: 30_000,
    retry: 1,
  })

  // Track which agent has been hydrated so refetches (or successful Apply
  // mutations that invalidate this query) don't re-inject the existing
  // policy on top of the operator's current state.
  const hydratedAgentRef = useRef<string | null>(null)

  // Hydrate the canvas with the agent's currently-bound policy when the
  // query resolves for the first time per-agent.  Subsequent refetches
  // are skipped (ref guard) so unsaved drafts never get clobbered.
  useEffect(() => {
    if (!selectedAgentId) return
    if (policyQuery.isLoading) return
    if (hydratedAgentRef.current === selectedAgentId) return

    const text = policyQuery.data?.policy ?? null
    if (text && text.trim().length > 0) {
      const sizeBytes = new TextEncoder().encode(text).length
      const hydratedBlocks: RawBlock[] = [{
        id: "existing-policy",
        templateId: "__existing__",
        name: `Currently bound · ${sizeBytes.toLocaleString()} bytes`,
        source: text,
      }]
      setRawBlocks(hydratedBlocks)
      setAppliedCedar(text)
      setAppliedDraftKey(draftKeyOf([], hydratedBlocks))
    } else {
      setRawBlocks([])
      setAppliedCedar(null)
      setAppliedDraftKey(draftKeyOf([], []))
    }
    hydratedAgentRef.current = selectedAgentId
  }, [selectedAgentId, policyQuery.data, policyQuery.isLoading])

  // UX-19 — any change to the rules or raw blocks after hydration (or after
  // a successful Apply) means the canvas is a draft again: the applied text
  // is withheld so the rail shows the draft source and the toolbar says
  // "Draft · not applied". Derived (not an effect) so there is no stale
  // frame. The hydrating render matches because the baseline key is
  // recorded from the hydrated state: the bound policy and no drafted rules
  // (rules carried over from another agent are a draft).
  const draftKey = useMemo(() => draftKeyOf(rules, rawBlocks), [rules, rawBlocks])
  const draftMatchesApplied = appliedDraftKey === null || draftKey === appliedDraftKey
  const appliedCedar = draftMatchesApplied ? lastAppliedCedar : null

  // ── Derived: DSL spec + client-side compile ──
  const spec: DeclarativePolicySpec = useMemo(
    () => ({ agent_id: selectedAgentId || "agent-placeholder", rules }),
    [selectedAgentId, rules],
  )

  const compiled = useMemo(() => compileClientSide(spec), [spec])

  // ── Mutations ──
  // Z26-FE — both branches below now route through the Revisions
  // orchestrator and return the `ProposalOutcome` envelope (with the
  // legacy `compiled_cedar` field carried in `detail` on the applied
  // path). We extract the compiled cedar opportunistically: it's
  // present on `applied_live`, absent on `queued_awaiting_approval`.
  const applyMutation = useMutation({
    mutationFn: async (): Promise<{
      raw: unknown
      fallbackCedar: string
      appliedKey: string
    }> => {
      // The draft this Apply submits — recorded as the new baseline on
      // success so later edits flip the canvas back to "Draft".
      const appliedKey = draftKey
      if (!selectedAgentId) throw new Error("Select an agent first")
      if (rules.length === 0 && rawBlocks.length === 0) {
        throw new Error("Add at least one rule or raw block before applying")
      }
      if (rules.length > 0 && !compiled.ok) {
        throw new Error(
          `Cannot apply — ${compiled.issues.length} rule${compiled.issues.length === 1 ? "" : "s"} invalid`,
        )
      }
      // Hybrid path: when raw blocks are present, take the raw-Cedar route
      // (concatenate declarative-compiled + raw blocks) and apply via the
      // raw `PUT /policies/:id` endpoint — the same one the raw editor uses.
      if (rawBlocks.length > 0) {
        const parts: string[] = []
        if (compiled.cedar.trim()) parts.push(compiled.cedar.trim())
        for (const block of rawBlocks) parts.push(block.source.trim())
        const fullCedar = parts.join("\n\n") + "\n"
        const raw = await api.policies.updateForProject(project.workspace_id, project.project_id, selectedAgentId, fullCedar)
        return { raw, fallbackCedar: fullCedar, appliedKey }
      }
      // Pure-declarative path.
      const resp = await api.policies.applyDeclarative(project.workspace_id, project.project_id, selectedAgentId, spec)
      // `compiled_cedar` is present on applied_live (handler merges
      // ApplyDeclarativePolicyResponse into the envelope) and absent
      // on queued. Carry the client-side preview as the fallback.
      const parsed = compiledCedarSchema.safeParse(resp)
      const detailCedar = parsed.success
        ? parsed.data.compiled_cedar
        : compiled.cedar
      return { raw: resp, fallbackCedar: detailCedar, appliedKey }
    },
    onSuccess: ({ raw, fallbackCedar, appliedKey }) => {
      const ruleNoun = rules.length === 1 ? "rule" : "rules"
      const blockNoun = rawBlocks.length === 1 ? "raw block" : "raw blocks"
      const parts: string[] = []
      if (rules.length > 0) parts.push(`${rules.length} ${ruleNoun}`)
      if (rawBlocks.length > 0) parts.push(`${rawBlocks.length} ${blockNoun}`)
      const summary = parts.join(" + ")
      handleProposalOutcome(raw, {
        wsId: project.workspace_id,
        pId: project.project_id,
        verbApplied: `Policy applied (${summary})`,
        verbQueued: `Policy submitted for approval (${summary})`,
        onApplied: () => {
          setAppliedCedar(fallbackCedar)
          // If the operator kept editing while Apply was in flight, the
          // baseline differs from the live draft and the canvas stays
          // "Draft".
          setAppliedDraftKey(appliedKey)
          // Update the cache so the next visit (or page refresh) loads the
          // new text from the server.  We *don't* re-hydrate the current
          // session — hydratedAgentRef pins the current agent so the
          // effect skips.
          qc.setQueryData(["policy", selectedAgentId], {
            agent_id: selectedAgentId,
            policy: fallbackCedar,
          })
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  // ── Rule list ops ──
  function openAddRule(kind?: PrimitiveKind, permit?: boolean) {
    setEditorMode("add")
    setEditorIndex(null)
    const initial: DraftRule = { ...EMPTY_DRAFT }
    if (kind !== undefined) initial.kind = kind
    if (permit !== undefined) initial.permit = permit
    // Armed by `?requireApproval=1`: the next rule starts as a forbid with
    // approval required (approval only makes sense on a forbid).
    if (approvalArmed && permit !== true) {
      initial.permit = false
      initial.requireApproval = true
    }
    setEditorInitial(initial)
    setEditorOpen(true)
  }

  function openEditRule(idx: number) {
    setEditorMode("edit")
    setEditorIndex(idx)
    setEditorInitial(ruleToDraft(rules[idx]))
    setEditorOpen(true)
  }

  function saveRuleFromEditor(draft: DraftRule) {
    const rule = draftToRule(draft)
    if (editorMode === "add") {
      setRules((prev) => [...prev, rule])
    } else if (editorIndex != null) {
      setRules((prev) => prev.map((r, i) => (i === editorIndex ? rule : r)))
    }
    if (rule.require_approval) setApprovalArmed(false)
    setEditorOpen(false)
  }

  // Templates → canvas. Raw-Cedar templates get the agent id substituted
  // here (the canvas does the same for drag-and-drop).
  const addRulesFromTemplate = useCallback((built: DeclarativeRule[], label: string) => {
    if (built.length === 0) return
    setRules((prev) => [...prev, ...built])
    toast.success(`Added ${built.length} rule${built.length === 1 ? "" : "s"} from “${label}”`)
  }, [])
  const addRawTemplate = useCallback((t: CanvasTemplate) => {
    if (!t.cedarSource) return
    const block: RawBlock = {
      id: `${t.id}-${Date.now()}`,
      templateId: t.id,
      name: t.name,
      source: t.cedarSource.replace(/\{\{AGENT_ID\}\}/g, selectedAgentId || "agent-placeholder"),
    }
    setRawBlocks((prev) => [...prev, block])
    toast.success(`Added “${t.name}” as a raw Cedar block`)
  }, [selectedAgentId])

  // `?template=<id>` — once per id, after the canvas has hydrated (so a raw
  // block added here isn't overwritten by the bound-policy hydration).
  useEffect(() => {
    if (!templateParam || !selectedAgentId || appliedDraftKey === null) return
    if (templateParamHandledRef.current === templateParam) return
    templateParamHandledRef.current = templateParam
    if (findTemplate(templateParam)) {
      setGalleryInitialId(templateParam)
      setGalleryOpen(true)
      return
    }
    const canvasTpl = DEFAULT_TEMPLATES.find((t) => t.id === templateParam)
    if (!canvasTpl) {
      toast.error(`Unknown template “${templateParam}”`)
      return
    }
    if (canvasTpl.cedarSource) addRawTemplate(canvasTpl)
    else if (canvasTpl.rules) addRulesFromTemplate(canvasTpl.rules, canvasTpl.name)
  }, [templateParam, selectedAgentId, appliedDraftKey, addRawTemplate, addRulesFromTemplate])

  function removeRule(idx: number) {
    setRules((prev) => prev.filter((_, i) => i !== idx))
  }

  function moveRule(idx: number, dir: -1 | 1) {
    setRules((prev) => {
      const next = prev.slice()
      const target = idx + dir
      if (target < 0 || target >= next.length) return prev
      const [r] = next.splice(idx, 1)
      next.splice(target, 0, r)
      return next
    })
  }

  // ── Simulator ──
  const simDecision = useMemo(() => {
    if (!simAction.trim() || !simResource.trim()) return null
    return simulateLocally(spec, {
      action: simAction.trim(),
      resource: simResource.trim(),
      path: simPath.trim() || undefined,
      mcpServer: simMcpServer.trim() || undefined,
      user:
        simUserTrust || simUserEmail
          ? {
              email: simUserEmail.trim() || undefined,
              trust: simUserTrust || undefined,
            }
          : undefined,
    })
  }, [spec, simAction, simResource, simPath, simMcpServer, simUserTrust, simUserEmail])

  // ── Copy cedar ──
  function handleCopyCedar() {
    const text = appliedCedar ?? compiled.cedar
    if (!text) return
    navigator.clipboard.writeText(text).then(() => {
      setCopiedCedar(true)
      setTimeout(() => setCopiedCedar(false), 2000)
    })
  }

  const previewCedar = appliedCedar ?? compiled.cedar
  const hasPreviewContent = previewCedar.trim().length > 0

  return (
    <PermissionGate
      minRole="admin"
      fallback={
        <div className="flex items-center justify-center py-24">
          <p className="text-sm text-muted-foreground">
            Policy builder requires Admin or higher.
          </p>
        </div>
      }
    >
      <TooltipProvider>
        {/* W5P-T6 — PageContainer owns the page gutter, so the header lines up
            with the tab bar (x=264 at md+) like every other console page. */}
        <PageContainer width="full" className="gap-4">
          {/* ── Header ──────────────────────────────────────────────── */}
          <div className="flex items-start justify-between gap-4 flex-wrap">
            <div>
              <div className="flex items-center gap-2 mb-1">
                <Link
                  href={`/workspaces/${project.workspace_id}/projects/${project.project_id}/policies`}
                  className="text-muted-foreground hover:text-foreground transition-colors"
                >
                  <ArrowLeft className="h-4 w-4" />
                </Link>
                <h1 className="text-xl font-semibold tracking-tight">Policy builder</h1>
              </div>
              <p className="text-muted-foreground text-sm">
                Start from a template, fill a few fields, and apply — no Cedar
                required. Enterprise authors can flip on{" "}
                <span className="font-medium">Advanced: raw Cedar</span> to drop
                to the raw editor.
              </p>
            </div>
            {selectedAgentId && (
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-2">
                  <Switch
                    id="raw-cedar-toggle"
                    checked={rawCedarVisible}
                    onCheckedChange={setRawCedarVisible}
                    data-testid="policy-raw-cedar-toggle"
                  />
                  <Label htmlFor="raw-cedar-toggle" className="text-xs cursor-pointer">
                    Advanced: raw Cedar
                  </Label>
                </div>
                {rawCedarVisible && (
                  <Link href={`/workspaces/${project.workspace_id}/projects/${project.project_id}/policies`}>
                    <Button
                      variant="outline"
                      size="sm"
                      className="gap-1.5"
                      data-testid="policy-raw-cedar-link"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      Edit raw policy
                    </Button>
                  </Link>
                )}
              </div>
            )}
          </div>

          {/* ── Target agent (defaults to the enforcing agent, R95-8) ── */}
          <section className="border border-border/60 bg-card">
            <div className="px-4 py-3 space-y-2">
              <div className="flex items-center gap-3 flex-wrap">
                <Label id="builder-target-agent-label" className="text-xs shrink-0" htmlFor="builder-target-agent">Target agent</Label>
                {agentResolution.options.length > 1 ? (
                  // W5P-T6 — design-system Select (was a native <select> that
                  // clipped "device:<host> (device agent · …" mid-label). The
                  // full agent name is the primary line; the role ("Device
                  // agent · enforced" / "Project agent") is secondary text.
                  <Select
                    value={selectedAgentId}
                    onValueChange={(v) => {
                      if (typeof v === "string") setPickedAgentId(v)
                    }}
                    items={agentResolution.options.map((id) => ({
                      value: id,
                      label: targetAgentName(id),
                    }))}
                  >
                    <SelectTrigger
                      size="sm"
                      id="builder-target-agent"
                      aria-labelledby="builder-target-agent-label"
                      data-testid="builder-target-agent"
                      className="max-w-full min-w-0 sm:min-w-80 text-xs"
                    >
                      <SelectValue>
                        {(value: unknown) =>
                          typeof value === "string" && value ? renderTargetAgent(value) : null
                        }
                      </SelectValue>
                    </SelectTrigger>
                    <SelectContent align="start" alignItemWithTrigger={false}>
                      {agentResolution.options.map((id) => (
                        <SelectItem
                          key={id}
                          value={id}
                          className="text-xs"
                          data-testid={`builder-target-agent-option-${id}`}
                        >
                          {renderTargetAgent(id)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <AgentChip
                    agentId={selectedAgentId}
                    agentName={agents.find(a => a.agent_id === selectedAgentId)?.name}
                    className="sm:w-80"
                  />
                )}
                {selectedAgentId && (
                  <span className="text-body text-muted-foreground ml-auto inline-flex items-center gap-2">
                    {policyQuery.isLoading ? (
                      <span>loading existing policy…</span>
                    ) : (
                      <>
                        {/* Existing-policy badge — distinguished from drafts */}
                        {rawBlocks.some(b => b.id === "existing-policy") && (
                          // W6P-T7: ok status tokens (AA in both themes) instead of
                          // a fixed green hex at 6% alpha, which was low-contrast on dark.
                          <span
                            className={`inline-flex items-center gap-1 text-eyebrow font-sans px-1.5 py-0.5 rounded ${intentClasses("ok")}`}
                            title="This agent already has a policy bound. Add or remove rules to update."
                            data-testid="builder-currently-bound"
                          >
                            <CheckCircle2 className="size-3" aria-hidden />
                            Currently bound
                          </span>
                        )}
                        <span>
                          {rules.length} rule{rules.length === 1 ? "" : "s"} drafted
                          {rawBlocks.length > 0 && (
                            <> · {rawBlocks.length} raw block{rawBlocks.length === 1 ? "" : "s"}</>
                          )}
                        </span>
                      </>
                    )}
                  </span>
                )}
              </div>
              {targetsNonEnforcingAgent && (
                <p role="alert" className="text-body text-amber-700 dark:text-amber-300" data-testid="builder-non-enforcing-warning">
                  This agent does not enforce policy on the endpoint — rules applied here won&apos;t reach the
                  device. Target the device agent instead.
                </p>
              )}
              {isEndpointProject && (
                <p className="text-body text-muted-foreground" data-testid="builder-shell-hint">
                  Shell-command rules (allow / block a command) aren&apos;t built here — use the{" "}
                  <Link
                    href={`/workspaces/${project.workspace_id}/projects/${project.project_id}/policies`}
                    className="underline"
                  >
                    Shell commands tab
                  </Link>{" "}
                  on the Policies page.
                </p>
              )}
            </div>
          </section>

          {/* ── ?requireApproval=1 hint (UX-31 setup path) ─────────── */}
          {selectedAgentId && approvalArmed && (
            <div
              role="status"
              className="flex items-start gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-body text-amber-900 dark:text-amber-200"
              data-testid="builder-require-approval-hint"
            >
              <UserCheck className="h-4 w-4 shrink-0 mt-0.5" aria-hidden />
              <div className="flex-1">
                <p className="font-medium">Setting up approvals</p>
                <p className="text-meta">
                  The next rule you add will be a block rule with “Require approval” already
                  switched on. Matching requests then wait in Approvals until someone decides.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setApprovalArmed(false)}
                className="inline-flex size-6 items-center justify-center rounded text-amber-900/70 hover:text-amber-900 dark:text-amber-200/70 dark:hover:text-amber-200"
                aria-label="Dismiss"
                data-testid="builder-require-approval-dismiss"
              >
                <X className="h-3.5 w-3.5" aria-hidden />
              </button>
            </div>
          )}

          {/* ── Canvas (full-bleed, replaces the legacy two-pane) ───── */}
          {selectedAgentId && (
            <PolicyCanvas
              rules={rules}
              rawBlocks={rawBlocks}
              agentId={selectedAgentId}
              agentName={agents.find(a => a.agent_id === selectedAgentId)?.name ?? selectedAgentId.slice(0, 8)}
              templates={DEFAULT_TEMPLATES}
              appliedCedar={appliedCedar}
              hydrationKey={appliedDraftKey}
              onAdd={(kind, permit) => openAddRule(kind, permit)}
              onTemplate={(extra) => setRules(prev => [...prev, ...extra])}
              onAddRawBlock={(block) => setRawBlocks(prev => [...prev, block])}
              onOpenTemplates={() => { setGalleryInitialId(null); setGalleryOpen(true) }}
              templateCount={GALLERY_TEMPLATE_COUNT}
              onRemoveRawBlock={(id) => setRawBlocks(prev => prev.filter(b => b.id !== id))}
              onEdit={(idx) => openEditRule(idx)}
              onDelete={(idx) => removeRule(idx)}
              onReorder={(next) => setRules(next)}
              toolbar={
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <div className="flex items-center gap-2 shrink-0" data-testid="policy-template-bar">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => { setGalleryInitialId(null); setGalleryOpen(true) }}
                      className="gap-1.5"
                      data-testid="policy-template-select"
                    >
                      <Sparkles className="h-3.5 w-3.5" aria-hidden />
                      Templates
                    </Button>
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        render={
                          <Button size="sm" variant="outline" className="gap-1.5" data-testid="builder-add-rule-menu" />
                        }
                      >
                        <Plus className="h-3.5 w-3.5" aria-hidden />
                        Add rule
                        <ChevronDown className="h-3.5 w-3.5 opacity-70" aria-hidden />
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="start" className="min-w-52">
                        <DropdownMenuItem onClick={() => openAddRule()} data-testid="builder-add-via-form">
                          <Pencil aria-hidden />
                          Add via form
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => setSwaggerOpen(true)} data-testid="builder-import-swagger">
                          <Upload aria-hidden />
                          Import from Swagger
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {!compiled.ok && rules.length > 0 && (
                      <span className="text-body text-rose-700 dark:text-rose-400 inline-flex items-center gap-1">
                        <AlertCircle className="h-3 w-3" />
                        {compiled.issues.length} invalid rule{compiled.issues.length === 1 ? "" : "s"}
                      </span>
                    )}
                    {compiled.ok && appliedCedar && (
                      <span
                        className="text-body text-emerald-700 dark:text-emerald-400 inline-flex items-center gap-1"
                        data-testid="builder-applied-chip"
                      >
                        <CheckCircle2 className="h-3 w-3" />
                        Applied
                      </span>
                    )}
                    {!appliedCedar && (rules.length > 0 || rawBlocks.length > 0) && (
                      <span
                        className="text-body inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-amber-800 dark:text-amber-300"
                        data-testid="builder-draft-chip"
                        title="The rail shows the draft preview. Apply the policy to make it live."
                      >
                        <Pencil className="h-3 w-3" aria-hidden />
                        Draft · not applied
                      </span>
                    )}
                    <Button
                      size="sm"
                      onClick={() => applyMutation.mutate()}
                      disabled={
                        applyMutation.isPending
                        || (rules.length > 0 && !compiled.ok)
                        || (rules.length === 0 && rawBlocks.length === 0)
                      }
                      className="gap-1.5"
                    >
                      {applyMutation.isPending ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Save className="h-3.5 w-3.5" />
                      )}
                      Apply policy
                    </Button>
                  </div>
                </div>
              }
            />
          )}

        </PageContainer>

        <RuleEditor
          open={editorOpen}
          initial={editorInitial}
          mcpServerNames={mcpServerNames}
          capabilityOptions={capabilityOptions}
          capabilitiesLoading={capabilitiesLoading}
          onSave={saveRuleFromEditor}
          onCancel={() => setEditorOpen(false)}
          mode={editorMode}
        />

        <TemplateGallery
          open={galleryOpen}
          onOpenChange={setGalleryOpen}
          initialTemplateId={galleryInitialId}
          isEndpointProject={isEndpointProject}
          capabilityOptions={capabilityOptions}
          capabilitiesLoading={capabilitiesLoading}
          onAddRules={addRulesFromTemplate}
          onAddRawTemplate={addRawTemplate}
        />

        <SwaggerImportDialog
          open={swaggerOpen}
          agentId={selectedAgentId}
          wsId={project.workspace_id}
          pId={project.project_id}
          onCancel={() => setSwaggerOpen(false)}
          onImported={(imported) => {
            setRules((prev) => [...prev, ...imported])
            setSwaggerOpen(false)
          }}
        />
      </TooltipProvider>
    </PermissionGate>
  )
}

export default function PolicyBuilderPage() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically, so `agent_id` is always present;
  // `?? ""` is a dead-but-safe narrowing fallback.
  const { project } = useProjectContext()
  return <PolicyBuilderPageInner agentId={project.agent_id ?? ""} />
}
