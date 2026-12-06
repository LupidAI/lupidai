"use client"
/**
 * R41 — Console capability-definition editor.
 *
 * Authors a `spec.capabilities[]` entry through a structured form and pushes
 * it as a manifest revision (NOT a per-scope toggle — that's R34). The flow:
 *
 *   1. fetch the project's live (or newest) manifest (`currentManifest`),
 *   2. deep-merge the new/edited/removed capability into a clone of its
 *      `spec.capabilities` block (PRESERVING `spec.runtime.binding_mode` and
 *      every other manifest field — a partial push silently wipes the rest),
 *   3. serialize the merged manifest back to YAML,
 *   4. mint a push token (`pushToken`) and push (`push`) with the token as a
 *      `Authorization: Bearer` header,
 *   5. surface the revision outcome (`validating` / `awaiting_approval` /
 *      `applied`) with a pointer to the Revisions tab to approve.
 *
 * The push route is operator-gated upstream (the caller only renders this for
 * operators) AND push-token-gated on the backend — the operator API key won't
 * work on `/revisions`.
 *
 * Client-side validation enforces the two raw-422 footguns:
 *   - `customer_visible === true` REQUIRES a non-empty `display`,
 *   - `default_enabled` + `risk` are always emitted (no serde defaults).
 */
import { useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { toast } from "sonner"
import yaml from "js-yaml"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import type {
  CreateRevisionResponse,
  ManifestCapabilityDecl,
  ManifestJson,
  ManifestRisk,
  ProjectManifestResponse,
} from "@/lib/types"

const RISK_VALUES: ManifestRisk[] = ["low", "medium", "high"]

/** A capability the operator is creating or editing. */
export interface CapabilityDefinitionDraft {
  id: string
  parent_id: string
  display: string
  description: string
  risk: ManifestRisk
  default_enabled: boolean
  customer_visible: boolean
  /** Comma-or-newline separated; split on submit. */
  tools: string
  /** Comma-or-newline separated capability ids. */
  requires: string
}

function emptyDraft(): CapabilityDefinitionDraft {
  return {
    id: "",
    parent_id: "",
    display: "",
    description: "",
    risk: "low",
    default_enabled: true,
    customer_visible: false,
    tools: "",
    requires: "",
  }
}

/** Seed a draft from an existing manifest capability (edit mode). */
function draftFromDecl(decl: ManifestCapabilityDecl): CapabilityDefinitionDraft {
  return {
    id: decl.id,
    parent_id: decl.parent_id ?? "",
    display: decl.display ?? "",
    description: decl.description ?? "",
    risk: decl.risk,
    default_enabled: decl.default_enabled,
    customer_visible: decl.customer_visible ?? false,
    tools: (decl.tools ?? []).join(", "),
    requires: (decl.requires ?? []).join(", "),
  }
}

/** Split a comma/newline-delimited free-text list into trimmed, deduped ids. */
function splitList(raw: string): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const part of raw.split(/[,\n]/)) {
    const t = part.trim()
    if (t && !seen.has(t)) {
      seen.add(t)
      out.push(t)
    }
  }
  return out
}

/**
 * Build the manifest capability declaration from a validated draft.
 * Always emits `default_enabled` + `risk`; omits empty optionals so the
 * manifest stays minimal. Preserves serde-default fields the editor doesn't
 * surface (`require_hitl`, `shared`, `irreversible_when_disabled`,
 * `display_order`) by carrying them over from the prior decl when editing.
 */
function declFromDraft(
  draft: CapabilityDefinitionDraft,
  prior: ManifestCapabilityDecl | undefined,
): ManifestCapabilityDecl {
  const tools = splitList(draft.tools)
  const requires = splitList(draft.requires)
  const decl: ManifestCapabilityDecl = {
    ...(prior ?? {}),
    id: draft.id.trim(),
    default_enabled: draft.default_enabled,
    risk: draft.risk,
    customer_visible: draft.customer_visible,
  }
  // Optional string fields — set when present, else strip a stale value.
  const parent = draft.parent_id.trim()
  if (parent) decl.parent_id = parent
  else delete decl.parent_id
  const display = draft.display.trim()
  if (display) decl.display = display
  else delete decl.display
  const description = draft.description.trim()
  if (description) decl.description = description
  else delete decl.description
  if (tools.length > 0) decl.tools = tools
  else delete decl.tools
  if (requires.length > 0) decl.requires = requires
  else delete decl.requires
  return decl
}

/**
 * Deep-merge `decl` into `manifest.spec.capabilities`, replacing any existing
 * capability with the same `id` (edit) or appending it (add). Returns a NEW
 * manifest object; never mutates the input. The rest of the manifest —
 * `spec.runtime.binding_mode` and every other field — is structurally cloned
 * and preserved.
 */
export function mergeCapability(
  manifest: ManifestJson,
  decl: ManifestCapabilityDecl,
): ManifestJson {
  const next = structuredClone(manifest)
  const caps = next.spec.capabilities ?? []
  const idx = caps.findIndex((c) => c.id === decl.id)
  if (idx >= 0) caps[idx] = decl
  else caps.push(decl)
  next.spec.capabilities = caps
  return next
}

/** Remove a capability by id, returning a NEW manifest. */
export function removeCapability(
  manifest: ManifestJson,
  capId: string,
): ManifestJson {
  const next = structuredClone(manifest)
  next.spec.capabilities = (next.spec.capabilities ?? []).filter(
    (c) => c.id !== capId,
  )
  return next
}

interface OutcomeBanner {
  state: string
  revisionId: string
}

interface CapabilityDefinitionEditorProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  wsId: string
  projectId: string
  /** Bound agent UUID — required for the push-token mint. */
  agentId: string
  /** When set, the form opens in edit mode seeded from this decl. */
  editing?: ManifestCapabilityDecl | null
  /** Existing capability ids (excluding the one being edited) for parent hints. */
  existingCapIds: string[]
  /** Called after a successful push so the page can refetch + show the link. */
  onPushed?: (outcome: OutcomeBanner) => void
}

export function CapabilityDefinitionEditor({
  open,
  onOpenChange,
  wsId,
  projectId,
  agentId,
  editing,
  existingCapIds,
  onPushed,
}: CapabilityDefinitionEditorProps): React.JSX.Element {
  const isEdit = !!editing
  const [draft, setDraft] = useState<CapabilityDefinitionDraft>(() =>
    editing ? draftFromDecl(editing) : emptyDraft(),
  )
  const [formError, setFormError] = useState<string | null>(null)

  // Reseed the draft whenever the dialog (re)opens for a different target.
  const [seededFor, setSeededFor] = useState<string | null>(null)
  const seedKey = `${open}:${editing?.id ?? "new"}`
  if (open && seededFor !== seedKey) {
    setDraft(editing ? draftFromDecl(editing) : emptyDraft())
    setFormError(null)
    setSeededFor(seedKey)
  } else if (!open && seededFor !== null) {
    setSeededFor(null)
  }

  const pushMut = useMutation({
    mutationFn: async (): Promise<CreateRevisionResponse> => {
      // 1. fetch the live manifest as the merge base.
      const current: ProjectManifestResponse = await api.revisions.currentManifest(
        wsId,
        projectId,
      )
      // 2. merge (NOT replace) the new/edited capability.
      const decl = declFromDraft(draft, editing ?? undefined)
      const merged = mergeCapability(current.manifest_json, decl)
      // 3. serialize back to YAML for the push body.
      const mergedYaml = yaml.dump(merged, { noRefs: true, lineWidth: -1 })
      // 4. mint a push token + push with it as Bearer.
      const tokenResp = await api.revisions.pushToken(agentId)
      return api.revisions.push(
        {
          manifest_yaml: mergedYaml,
          parent_revision_id: current.revision_id,
          proposed_via: "console",
          source_system: "manual",
        },
        tokenResp.token,
      )
    },
    onSuccess: (resp) => {
      // The parent owns the success toast (it knows whether to point the
      // operator at the Revisions tab) — we just hand back the outcome.
      onPushed?.({ state: resp.state, revisionId: resp.revision_id })
      onOpenChange(false)
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const validate = (): string | null => {
    const id = draft.id.trim()
    if (!id) return "Capability id is required."
    if (!/^[a-z][a-z0-9_]*$/.test(id))
      return "Id must be lowercase snake_case (^[a-z][a-z0-9_]*$)."
    if (draft.customer_visible && !draft.display.trim())
      return "Customer-visible capabilities require a display label."
    return null
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const err = validate()
    if (err) {
      setFormError(err)
      return
    }
    setFormError(null)
    pushMut.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-w-lg"
        data-testid="capability-definition-editor"
      >
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>
              {isEdit ? "Edit capability definition" : "Add capability definition"}
            </DialogTitle>
            <DialogDescription>
              Authors a manifest revision. After submit, approve it on the
              Revisions tab before it becomes per-scope toggleable.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-4">
            <div className="space-y-1.5">
              <Label htmlFor="cap-id">
                Id <span className="text-destructive">*</span>
              </Label>
              <Input
                id="cap-id"
                data-testid="cap-field-id"
                value={draft.id}
                disabled={isEdit}
                placeholder="web_search"
                onChange={(e) => setDraft({ ...draft, id: e.target.value })}
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="cap-parent">Parent</Label>
                <select
                  id="cap-parent"
                  data-testid="cap-field-parent"
                  className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50"
                  value={draft.parent_id}
                  onChange={(e) =>
                    setDraft({ ...draft, parent_id: e.target.value })
                  }
                >
                  <option value="">— none —</option>
                  {existingCapIds.map((cid) => (
                    <option key={cid} value={cid}>
                      {cid}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="cap-risk">Risk</Label>
                <select
                  id="cap-risk"
                  data-testid="cap-field-risk"
                  className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50"
                  value={draft.risk}
                  onChange={(e) =>
                    setDraft({ ...draft, risk: e.target.value as ManifestRisk })
                  }
                >
                  {RISK_VALUES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="cap-display">
                Display
                {draft.customer_visible && (
                  <span className="text-destructive"> *</span>
                )}
              </Label>
              <Input
                id="cap-display"
                data-testid="cap-field-display"
                value={draft.display}
                placeholder="Web search"
                onChange={(e) =>
                  setDraft({ ...draft, display: e.target.value })
                }
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="cap-description">Description</Label>
              <Textarea
                id="cap-description"
                data-testid="cap-field-description"
                rows={2}
                value={draft.description}
                onChange={(e) =>
                  setDraft({ ...draft, description: e.target.value })
                }
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="cap-tools">Tools (comma-separated)</Label>
              <Input
                id="cap-tools"
                data-testid="cap-field-tools"
                value={draft.tools}
                placeholder="tavily_search, brave_search"
                onChange={(e) => setDraft({ ...draft, tools: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="cap-requires">Requires capabilities (comma-separated)</Label>
              <Input
                id="cap-requires"
                data-testid="cap-field-requires"
                value={draft.requires}
                placeholder="network_egress"
                onChange={(e) =>
                  setDraft({ ...draft, requires: e.target.value })
                }
              />
            </div>

            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="cap-default-enabled" className="cursor-pointer">
                Default enabled
              </Label>
              <Switch
                id="cap-default-enabled"
                data-testid="cap-field-default-enabled"
                checked={draft.default_enabled}
                onCheckedChange={(v) =>
                  setDraft({ ...draft, default_enabled: v })
                }
              />
            </div>

            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="cap-customer-visible" className="cursor-pointer">
                Customer visible
              </Label>
              <Switch
                id="cap-customer-visible"
                data-testid="cap-field-customer-visible"
                checked={draft.customer_visible}
                onCheckedChange={(v) =>
                  setDraft({ ...draft, customer_visible: v })
                }
              />
            </div>

            {formError && (
              <p
                role="alert"
                data-testid="cap-form-error"
                className="text-sm text-destructive"
              >
                {formError}
              </p>
            )}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => onOpenChange(false)}
              disabled={pushMut.isPending}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              data-testid="cap-form-submit"
              disabled={pushMut.isPending}
            >
              {pushMut.isPending
                ? "Pushing revision…"
                : isEdit
                  ? "Save & push revision"
                  : "Add & push revision"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
