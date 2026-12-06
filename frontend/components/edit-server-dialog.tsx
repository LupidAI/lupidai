"use client"
import { useState, useEffect } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Server, X, KeyRound, Lock, ShieldOff } from "lucide-react"
import { Dialog, DialogContent } from "@/components/ui/dialog"
import { api } from "@/lib/api"
import type { McpServer } from "@/lib/types"
import { cn } from "@/lib/utils"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"

// ─── Auth-type config (subset that PUT accepts) ──────────────────────────────
// Backend `PUT /mcp/servers/:id` accepts auth_type changes through
// crates/agentum-api/src/routes/mcp_servers.rs:467 (passed straight to
// `update_from_existing`). OAuth/external are immutable through PUT — to
// switch credential strategy you must delete + re-register.

const AUTH_TYPES = [
  { id: "none",   label: "None",          icon: ShieldOff },
  { id: "bearer", label: "Bearer Token",  icon: KeyRound  },
  { id: "header", label: "Custom Header", icon: KeyRound  },
] as const

type EditableAuthType = typeof AUTH_TYPES[number]["id"]

const inputCls = cn(
  "w-full rounded-md border border-border bg-muted/25 px-3 py-2.5",
  "text-body text-foreground placeholder:text-fg-tertiary",
  "outline-none focus:border-primary/60 focus:ring-2 focus:ring-primary/15 transition-all",
)
const labelCls = "text-body font-medium text-fg-secondary mb-1.5 inline-block"

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <span className="text-body font-bold uppercase tracking-mono text-fg-secondary shrink-0">{title}</span>
        <div className="flex-1 h-px bg-border/60" />
      </div>
      {children}
    </div>
  )
}

// ─── URL validator (mirrors validate_url in mcp_servers.rs:101) ──────────────
const BLOCKED_HOST_PREFIXES = [
  "localhost", "127.", "0.0.0.0", "169.254.",
  "10.", "192.168.",
  "172.16.","172.17.","172.18.","172.19.","172.20.","172.21.","172.22.","172.23.",
  "172.24.","172.25.","172.26.","172.27.","172.28.","172.29.","172.30.","172.31.",
  "[::1]", "[::ffff:",
]
function validateUrl(raw: string): string | null {
  const url = raw.trim()
  if (!url) return "URL is required"
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    return "URL must start with http:// or https://"
  }
  const stripped = url.replace(/^https?:\/\//, "")
  const hostAndPort = stripped.split("/")[0] ?? ""
  let host: string
  if (hostAndPort.startsWith("[")) {
    const end = hostAndPort.indexOf("]")
    host = (end >= 0 ? hostAndPort.slice(0, end + 1) : hostAndPort).toLowerCase()
  } else {
    host = (hostAndPort.split(":")[0] ?? "").toLowerCase()
  }
  if (BLOCKED_HOST_PREFIXES.some(p => host.startsWith(p))) {
    return "URL must not target internal or metadata addresses"
  }
  return null
}

interface Props {
  server: McpServer
  open: boolean
  onOpenChange: (open: boolean) => void
  wsId: string
  pId: string
}

export function EditServerDialog({ server, open, onOpenChange, wsId, pId }: Props) {
  const qc = useQueryClient()

  // OAuth / external-credential servers can't change auth_type via PUT without
  // breaking their credential pipeline; lock the field for those rows.
  const authLocked = server.auth_type === "oauth2_cc" || server.has_external_credential

  const initialAuthType: EditableAuthType =
    server.auth_type === "bearer" || server.auth_type === "header" || server.auth_type === "none"
      ? server.auth_type
      : "none"

  const [name, setName] = useState(server.name)
  const [description, setDescription] = useState(server.description ?? "")
  const [url, setUrl] = useState(server.url)
  const [authType, setAuthType] = useState<EditableAuthType>(initialAuthType)
  const [authHeaderName, setAuthHeaderName] = useState(server.auth_header_name ?? "Authorization")
  const [rotateKey, setRotateKey] = useState(false)
  const [apiKey, setApiKey] = useState("")

  // Keep local state in sync if the underlying server changes (drawer remounts).
  useEffect(() => {
    if (!open) return
    setName(server.name)
    setDescription(server.description ?? "")
    setUrl(server.url)
    setAuthType(initialAuthType)
    setAuthHeaderName(server.auth_header_name ?? "Authorization")
    setRotateKey(false)
    setApiKey("")
  }, [server.server_id, open, initialAuthType, server.auth_header_name, server.description, server.name, server.url])

  const update = useMutation({
    mutationFn: () => {
      // Build a minimal partial body — only send fields that actually changed,
      // so we don't accidentally clobber unrelated server-side state.
      const body: Partial<{
        name: string; description: string; url: string;
        auth_type: string; auth_header_name: string; api_key: string; status: string;
      }> = {}
      if (name.trim() !== server.name) body.name = name.trim()
      if (description !== (server.description ?? "")) body.description = description
      if (url.trim() !== server.url) body.url = url.trim()
      if (!authLocked && authType !== initialAuthType) body.auth_type = authType
      if ((authType === "bearer" || authType === "header") &&
          authHeaderName.trim() !== (server.auth_header_name ?? "Authorization")) {
        body.auth_header_name = authHeaderName.trim()
      }
      if (rotateKey && apiKey !== "" && (authType === "bearer" || authType === "header")) {
        body.api_key = apiKey
      }
      return api.mcp.servers.update(wsId, pId, server.server_id, body)
    },
    onSuccess: (raw) => {
      // Z27-FE — MCP server PUT routes through Revisions; envelope is
      // a `ProposalOutcome`. Surface the unified toast and only flush
      // cache on the applied-live path.
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: `MCP server "${name}" saved`,
        verbQueued: `MCP server "${name}" change submitted for approval`,
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["mcp-servers"] })
          qc.invalidateQueries({ queryKey: ["mcp-server", server.server_id] })
        },
        onAny: () => onOpenChange(false),
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const urlError = url.trim() ? validateUrl(url) : "URL is required"
  const nameError = name.trim() === "" ? "Name is required" : (name.length > 255 ? "Name must be ≤255 characters" : null)
  const dirty =
    name.trim() !== server.name ||
    description !== (server.description ?? "") ||
    url.trim() !== server.url ||
    (!authLocked && authType !== initialAuthType) ||
    ((authType === "bearer" || authType === "header") && authHeaderName.trim() !== (server.auth_header_name ?? "Authorization")) ||
    (rotateKey && apiKey !== "")
  const canSubmit = !nameError && !urlError && dirty && !update.isPending

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-[640px] p-0 gap-0 overflow-hidden"
        showCloseButton={false}
      >
        <div className="flex items-start gap-3 px-5 pt-5 pb-4 border-b border-border/[0.10]">
          <span className="size-10 flex items-center justify-center shrink-0 bg-emerald-500/[0.14] text-emerald-500">
            <Server className="size-5" />
          </span>
          <div className="flex-1 min-w-0">
            <h2 className="text-subhead font-semibold tracking-tight leading-snug">Edit MCP Server</h2>
            <p className="text-body text-fg-tertiary mt-0.5">
              Update server metadata. Credential strategy (OAuth / external) is immutable; delete + re-register to switch.
            </p>
          </div>
          <button
            onClick={() => onOpenChange(false)}
            className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.10] transition-all shrink-0"
            aria-label="Close"
          >
            <X className="size-3.5" />
          </button>
        </div>

        <div className="px-5 py-4 space-y-5 max-h-[calc(85vh-9rem)] overflow-y-auto">
          <Section title="Identity">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className={labelCls}>Name *</label>
                <input
                  className={cn(inputCls, nameError && "border-rose-500/60 focus:border-rose-500/60 focus:ring-rose-500/20")}
                  value={name}
                  onChange={e => setName(e.target.value)}
                  maxLength={255}
                />
                {nameError && <p className="text-body text-rose-500/85 mt-1">{nameError}</p>}
              </div>
              <div>
                <label className={labelCls}>URL *</label>
                <input
                  className={cn(inputCls, urlError && "border-rose-500/60 focus:border-rose-500/60 focus:ring-rose-500/20")}
                  value={url}
                  onChange={e => setUrl(e.target.value)}
                />
                {urlError && <p className="text-body text-rose-500/85 mt-1">{urlError}</p>}
              </div>
              <div className="sm:col-span-2">
                <label className={labelCls}>Description</label>
                <input
                  className={inputCls}
                  value={description}
                  onChange={e => setDescription(e.target.value)}
                />
              </div>
            </div>
          </Section>

          {!authLocked && (
            <Section title="Authentication">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {AUTH_TYPES.map(({ id, label, icon: Icon }) => {
                  const selected = authType === id
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setAuthType(id)}
                      className={cn(
                        "flex items-center gap-2 p-3 rounded-md border text-left transition-all",
                        selected
                          ? "border-2 border-sky-500/50 bg-sky-500/[0.08] text-sky-400"
                          : "border-border bg-muted/[0.05] hover:bg-muted/[0.10] hover:border-fg-tertiary/40"
                      )}
                    >
                      <Icon className={cn("size-3.5 shrink-0", selected ? "" : "text-fg-tertiary")} />
                      <span className={cn("text-body font-semibold", selected ? "" : "text-fg-secondary")}>{label}</span>
                    </button>
                  )
                })}
              </div>

              {(authType === "bearer" || authType === "header") && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
                  <div>
                    <label className={labelCls}>Header name</label>
                    <input
                      className={inputCls}
                      value={authHeaderName}
                      onChange={e => setAuthHeaderName(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className={labelCls}>
                      <span className="inline-flex items-center gap-2">
                        Rotate API key
                        <input
                          type="checkbox"
                          checked={rotateKey}
                          onChange={e => setRotateKey(e.target.checked)}
                          className="size-3.5 align-middle"
                        />
                      </span>
                    </label>
                    <input
                      className={inputCls}
                      type="password"
                      placeholder={rotateKey ? "New encrypted secret" : "Leave unchanged"}
                      value={apiKey}
                      onChange={e => setApiKey(e.target.value)}
                      disabled={!rotateKey}
                    />
                  </div>
                </div>
              )}
            </Section>
          )}

          {authLocked && (
            <p className="text-body text-fg-tertiary">
              <Lock className="inline size-3 mr-1 align-text-bottom" />
              {server.auth_type === "oauth2_cc"
                ? "This server uses OAuth 2.0. Token URL, client ID, and scopes can only be changed by deleting and re-registering."
                : "This server resolves credentials from an external secrets manager. Change the secret in the source system; the gateway will pick it up on the next cache miss."}
            </p>
          )}
        </div>

        <div className="px-5 py-3 border-t border-border/[0.10] flex items-center justify-end gap-2 bg-muted/[0.02]">
          <button
            onClick={() => onOpenChange(false)}
            className="inline-flex items-center h-8 px-3 rounded-sm text-body font-medium text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.08] transition-colors"
          >
            Cancel
          </button>
          <button
            onClick={() => update.mutate()}
            disabled={!canSubmit}
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-sm border border-emerald-500/40 bg-emerald-500/[0.08] text-body font-medium text-emerald-400 hover:bg-emerald-500/[0.14] transition-colors disabled:opacity-40 disabled:hover:bg-emerald-500/[0.08]"
          >
            {update.isPending ? "Saving…" : "Save Changes"}
          </button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
