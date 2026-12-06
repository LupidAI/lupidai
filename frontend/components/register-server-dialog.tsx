"use client"
import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Plus, Server, X, KeyRound, RefreshCw, ShieldOff, KeyRound as KeySquare } from "lucide-react"
import { Dialog, DialogContent } from "@/components/ui/dialog"
import { api } from "@/lib/api"
import type { McpCredentialSource } from "@/lib/types"
import { cn } from "@/lib/utils"
import { BrandIcon } from "@/components/brand/brand-icon"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"

// Wrap BrandIcon as a Lucide-shaped React component for the
// {icon: ComponentType} rows below.  Same component-shape contract
// (className, size?), specific brand baked in.
const AwsBrand = ({ className }: { className?: string }) => <BrandIcon name="aws" size={16} className={className} />
const HashicorpBrand = ({ className }: { className?: string }) => <BrandIcon name="hashicorp" size={16} className={className} />
const AzureBrand = ({ className }: { className?: string }) => <BrandIcon name="azure" size={16} className={className} />

// ─── Auth-type config ─────────────────────────────────────────────────────────

const AUTH_TYPES = [
  { id: "none",     label: "None",                desc: "Public MCP server",                   icon: ShieldOff, accent: "border-zinc-500/45    bg-zinc-500/[0.08]    text-zinc-400"    },
  { id: "bearer",   label: "Bearer Token",        desc: "Authorization header w/ static key",  icon: KeyRound,  accent: "border-sky-500/45     bg-sky-500/[0.08]     text-sky-400"     },
  { id: "header",   label: "Custom Header",       desc: "API key in any custom header",        icon: KeyRound,  accent: "border-teal-500/45    bg-teal-500/[0.08]    text-teal-400"    },
  { id: "oauth2_cc",label: "OAuth 2.0 (Client Credentials)", desc: "Auto-rotated bearer tokens", icon: RefreshCw, accent: "border-violet-500/45  bg-violet-500/[0.08]  text-violet-400"  },
] as const

type AuthTypeId = typeof AUTH_TYPES[number]["id"]

// ─── Credential-source config ────────────────────────────────────────────────
// Mirrors the validation gate at
// crates/agentum-api/src/routes/mcp_servers.rs:237 ("static" | "aws_sm" | "hashicorp" | "azure_kv").
//
// Real brand marks for the cloud-managed credential backends. Static stays
// generic (not a brand).
const CREDENTIAL_SOURCES = [
  { id: "static",    label: "Static",              desc: "API key stored encrypted in Agentum",     icon: KeySquare,      accent: "border-zinc-500/45    bg-zinc-500/[0.08]    text-zinc-400" },
  { id: "aws_sm",    label: "AWS Secrets Manager", desc: "Resolved on each request via AWS",        icon: AwsBrand,       accent: "border-orange-500/45  bg-orange-500/[0.08]  text-orange-400" },
  { id: "hashicorp", label: "HashiCorp Vault",     desc: "Resolved via Vault KV path",              icon: HashicorpBrand, accent: "border-amber-500/45   bg-amber-500/[0.08]   text-amber-400" },
  { id: "azure_kv",  label: "Azure Key Vault",     desc: "Resolved via Azure Key Vault secret name", icon: AzureBrand,    accent: "border-sky-500/45    bg-sky-500/[0.08]    text-sky-700 dark:text-sky-400" },
] as const

const REF_PLACEHOLDER: Record<McpCredentialSource, string> = {
  static:    "",
  aws_sm:    "arn:aws:secretsmanager:us-east-1:123456789012:secret:my-mcp-key-AbCdEf",
  hashicorp: "secret/data/mcp/my-server",
  azure_kv:  "https://my-vault.vault.azure.net/secrets/my-mcp-key",
}

// ─── Input style ──────────────────────────────────────────────────────────────

const inputCls = cn(
  "w-full rounded-md border border-border bg-muted/25 px-3 py-2.5",
  "text-body text-foreground placeholder:text-fg-tertiary",
  "outline-none focus:border-primary/60 focus:ring-2 focus:ring-primary/15 transition-all",
)

const labelCls = "text-body font-medium text-fg-secondary mb-1.5 inline-block"

// ─── Section divider ──────────────────────────────────────────────────────────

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

// ─── URL & header validators (mirror crates/agentum-api/src/routes/mcp_servers.rs) ──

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

// ─── Component ────────────────────────────────────────────────────────────────

export function RegisterServerDialog({ wsId, pId }: { wsId: string; pId: string }) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState("")
  const [url, setUrl] = useState("")
  const [description, setDescription] = useState("")
  const [authType, setAuthType] = useState<AuthTypeId>("none")
  const [authHeaderName, setAuthHeaderName] = useState("Authorization")
  const [apiKey, setApiKey] = useState("")
  const [oauthClientId, setOauthClientId] = useState("")
  const [oauthClientSecret, setOauthClientSecret] = useState("")
  const [oauthTokenUrl, setOauthTokenUrl] = useState("")
  const [oauthScopes, setOauthScopes] = useState("")
  const [credentialSource, setCredentialSource] = useState<McpCredentialSource>("static")
  const [credentialRef, setCredentialRef] = useState("")
  const [credentialTtl, setCredentialTtl] = useState("300")

  const reset = () => {
    setName(""); setUrl(""); setDescription("")
    setAuthType("none"); setAuthHeaderName("Authorization"); setApiKey("")
    setOauthClientId(""); setOauthClientSecret(""); setOauthTokenUrl(""); setOauthScopes("")
    setCredentialSource("static"); setCredentialRef(""); setCredentialTtl("300")
  }

  // Mutual-exclusion logic mirrors register_server() in mcp_servers.rs:244-296.
  const usingExternal = credentialSource !== "static"
  const usingOauth = authType === "oauth2_cc"
  const conflict = usingExternal && usingOauth

  const register = useMutation<unknown, Error, void>({
    mutationFn: () => {
      const ttlNum = credentialTtl.trim() === "" ? undefined : Number(credentialTtl)
      return api.mcp.servers.register(wsId, pId, {
        name: name.trim(),
        url: url.trim(),
        description: description.trim() || undefined,
        auth_type: authType,
        auth_header_name: authType === "header" || authType === "bearer" ? authHeaderName.trim() || undefined : undefined,
        api_key: usingExternal || usingOauth || authType === "none" ? undefined : (apiKey || undefined),
        oauth_client_id:     usingOauth ? oauthClientId.trim()     : undefined,
        oauth_client_secret: usingOauth ? oauthClientSecret        : undefined,
        oauth_token_url:     usingOauth ? oauthTokenUrl.trim()     : undefined,
        oauth_scopes:        usingOauth && oauthScopes.trim() ? oauthScopes.trim() : undefined,
        credential_source:   usingExternal ? credentialSource : undefined,
        credential_ref:      usingExternal ? credentialRef.trim() : undefined,
        credential_cache_ttl_seconds:
          usingExternal && Number.isFinite(ttlNum) && (ttlNum as number) > 0 ? (ttlNum as number) : undefined,
      })
    },
    onSuccess: (raw) => {
      // Z27-FE — MCP server register now routes through Revisions and
      // returns a `ProposalOutcome` envelope. Surface a toast with a
      // View-revision link; only flush the list cache + reset/close
      // the dialog when the change actually applied.
      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: `MCP server "${name}" saved`,
        verbQueued: `MCP server "${name}" change submitted for approval`,
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["mcp-servers"] })
        },
        onAny: () => {
          // Always close the dialog so the operator isn't stuck on a
          // dialog that's already been queued/applied.
          reset()
          setOpen(false)
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  // Client-side gates (server validates again — these are for UX, not security).
  const urlError = url.trim() ? validateUrl(url) : null
  const oauthTokenUrlError = usingOauth && oauthTokenUrl.trim() ? validateUrl(oauthTokenUrl) : null
  const oauthReady = !usingOauth ||
    (oauthClientId.trim() !== "" && oauthClientSecret !== "" && oauthTokenUrl.trim() !== "" && !oauthTokenUrlError)
  const credentialReady = !usingExternal || credentialRef.trim() !== ""
  const ttlValid = !usingExternal || credentialTtl.trim() === "" || (Number(credentialTtl) > 0)
  const canSubmit =
    name.trim() !== "" &&
    url.trim() !== "" &&
    !urlError &&
    !conflict &&
    oauthReady &&
    credentialReady &&
    ttlValid &&
    !register.isPending

  return (
    <>
      <button
        onClick={() => setOpen(true)}
        className="inline-flex items-center gap-1.5 h-8 px-3 rounded-sm border border-border/70 bg-foreground/[0.03] text-body font-medium text-fg-secondary hover:bg-foreground/[0.07] hover:border-border transition-colors"
        data-testid="register-server-trigger"
      >
        <Plus className="size-3.5" />
        Register Server
      </button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent
          className="sm:max-w-[640px] p-0 gap-0 overflow-hidden"
          showCloseButton={false}
        >
          {/* Header */}
          <div className="flex items-start gap-3 px-5 pt-5 pb-4 border-b border-border/[0.10]">
            <span className="size-10 flex items-center justify-center shrink-0 bg-emerald-500/[0.14] text-emerald-500">
              <Server className="size-5" />
            </span>
            <div className="flex-1 min-w-0">
              <h2 className="text-subhead font-semibold tracking-tight leading-snug">Register MCP Server</h2>
              <p className="text-body text-fg-tertiary mt-0.5">
                Add an external Model Context Protocol server. Secrets are stored encrypted at rest.
              </p>
            </div>
            <button
              onClick={() => setOpen(false)}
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
                    className={inputCls}
                    placeholder="stripe-mcp"
                    value={name}
                    onChange={e => setName(e.target.value)}
                    autoFocus
                    maxLength={255}
                  />
                </div>
                <div>
                  <label className={labelCls}>URL *</label>
                  <input
                    className={cn(inputCls, urlError && "border-rose-500/60 focus:border-rose-500/60 focus:ring-rose-500/20")}
                    placeholder="https://mcp.example.com"
                    value={url}
                    onChange={e => setUrl(e.target.value)}
                  />
                  {urlError && <p className="text-body text-rose-500/85 mt-1">{urlError}</p>}
                </div>
                <div className="sm:col-span-2">
                  <label className={labelCls}>Description</label>
                  <input
                    className={inputCls}
                    placeholder="Short description (optional)"
                    value={description}
                    onChange={e => setDescription(e.target.value)}
                  />
                </div>
              </div>
            </Section>

            <Section title="Authentication">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {AUTH_TYPES.map(({ id, label, desc, icon: Icon, accent }) => {
                  const selected = authType === id
                  // Block oauth2_cc when an external credential source is selected
                  // (server-side rule at mcp_servers.rs:244).
                  const disabled = id === "oauth2_cc" && usingExternal
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => !disabled && setAuthType(id)}
                      disabled={disabled}
                      className={cn(
                        "flex items-start gap-2.5 p-3 rounded-md border text-left transition-all",
                        disabled
                          ? "border-border/30 bg-muted/[0.02] opacity-40 cursor-not-allowed"
                          : selected
                            ? cn("border-2", accent)
                            : "border-border bg-muted/[0.05] hover:bg-muted/[0.10] hover:border-fg-tertiary/40"
                      )}
                      title={disabled ? "OAuth is not compatible with external credential sources" : undefined}
                    >
                      <Icon className={cn("size-4 mt-0.5 shrink-0", selected && !disabled ? "" : "text-fg-tertiary")} />
                      <div className="min-w-0">
                        <div className={cn("text-body font-semibold leading-tight", selected && !disabled ? "" : "text-fg-secondary")}>
                          {label}
                        </div>
                        <div className={cn("text-body mt-0.5 leading-snug", selected && !disabled ? "opacity-75" : "text-fg-tertiary")}>
                          {desc}
                        </div>
                      </div>
                    </button>
                  )
                })}
              </div>

              {(authType === "bearer" || authType === "header") && !usingExternal && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
                  <div>
                    <label className={labelCls}>Header name</label>
                    <input
                      className={inputCls}
                      placeholder="Authorization"
                      value={authHeaderName}
                      onChange={e => setAuthHeaderName(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className={labelCls}>API key / token</label>
                    <input
                      className={inputCls}
                      type="password"
                      placeholder="Stored encrypted"
                      value={apiKey}
                      onChange={e => setApiKey(e.target.value)}
                    />
                  </div>
                </div>
              )}

              {usingOauth && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
                  <div className="sm:col-span-2">
                    <label className={labelCls}>Token URL *</label>
                    <input
                      className={cn(inputCls, oauthTokenUrlError && "border-rose-500/60 focus:border-rose-500/60 focus:ring-rose-500/20")}
                      placeholder="https://idp.example.com/oauth/token"
                      value={oauthTokenUrl}
                      onChange={e => setOauthTokenUrl(e.target.value)}
                    />
                    {oauthTokenUrlError && <p className="text-body text-rose-500/85 mt-1">{oauthTokenUrlError}</p>}
                  </div>
                  <div>
                    <label className={labelCls}>Client ID *</label>
                    <input
                      className={inputCls}
                      placeholder="abc123"
                      value={oauthClientId}
                      onChange={e => setOauthClientId(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className={labelCls}>Client secret *</label>
                    <input
                      className={inputCls}
                      type="password"
                      placeholder="Stored encrypted"
                      value={oauthClientSecret}
                      onChange={e => setOauthClientSecret(e.target.value)}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label className={labelCls}>Scopes</label>
                    <input
                      className={inputCls}
                      placeholder="api:read api:write"
                      value={oauthScopes}
                      onChange={e => setOauthScopes(e.target.value)}
                    />
                  </div>
                </div>
              )}
            </Section>

            <Section title="Credential Source">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {CREDENTIAL_SOURCES.map(({ id, label, desc, icon: Icon, accent }) => {
                  const selected = credentialSource === id
                  // OAuth + external are mutually exclusive (mcp_servers.rs:244).
                  const disabled = usingOauth && id !== "static"
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => !disabled && setCredentialSource(id as McpCredentialSource)}
                      disabled={disabled}
                      className={cn(
                        "flex items-start gap-2.5 p-3 rounded-md border text-left transition-all",
                        disabled
                          ? "border-border/30 bg-muted/[0.02] opacity-40 cursor-not-allowed"
                          : selected
                            ? cn("border-2", accent)
                            : "border-border bg-muted/[0.05] hover:bg-muted/[0.10] hover:border-fg-tertiary/40"
                      )}
                      title={disabled ? "OAuth uses its own credential storage; pick Static or change auth type" : undefined}
                    >
                      <Icon className={cn("size-4 mt-0.5 shrink-0", selected && !disabled ? "" : "text-fg-tertiary")} />
                      <div className="min-w-0">
                        <div className={cn("text-body font-semibold leading-tight", selected && !disabled ? "" : "text-fg-secondary")}>
                          {label}
                        </div>
                        <div className={cn("text-body mt-0.5 leading-snug", selected && !disabled ? "opacity-75" : "text-fg-tertiary")}>
                          {desc}
                        </div>
                      </div>
                    </button>
                  )
                })}
              </div>

              {usingExternal && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
                  <div className="sm:col-span-2">
                    <label className={labelCls}>Reference *</label>
                    <input
                      className={inputCls}
                      placeholder={REF_PLACEHOLDER[credentialSource]}
                      value={credentialRef}
                      onChange={e => setCredentialRef(e.target.value)}
                    />
                    <p className="text-body text-fg-tertiary mt-1">
                      Path/ARN/URL the gateway uses to look up the secret on demand.
                    </p>
                  </div>
                  <div>
                    <label className={labelCls}>Cache TTL (s)</label>
                    <input
                      className={cn(inputCls, !ttlValid && "border-rose-500/60 focus:border-rose-500/60 focus:ring-rose-500/20")}
                      placeholder="300"
                      inputMode="numeric"
                      value={credentialTtl}
                      onChange={e => setCredentialTtl(e.target.value)}
                    />
                    <p className="text-body text-fg-tertiary mt-1">
                      Default 300. Stale-tolerated up to 2× on fetch failure.
                    </p>
                  </div>
                </div>
              )}
            </Section>

            {conflict && (
              <p className="text-body text-rose-500/85">
                OAuth and external credential sources are mutually exclusive. Choose one strategy.
              </p>
            )}
          </div>

          {/* Footer */}
          <div className="px-5 py-3 border-t border-border/[0.10] flex items-center justify-end gap-2 bg-muted/[0.02]">
            <button
              onClick={() => setOpen(false)}
              className="inline-flex items-center h-8 px-3 rounded-sm text-body font-medium text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.08] transition-colors"
            >
              Cancel
            </button>
            <button
              onClick={() => register.mutate()}
              disabled={!canSubmit}
              className="inline-flex items-center gap-1.5 h-8 px-3 rounded-sm border border-emerald-500/40 bg-emerald-500/[0.08] text-body font-medium text-emerald-400 hover:bg-emerald-500/[0.14] transition-colors disabled:opacity-40 disabled:hover:bg-emerald-500/[0.08]"
            >
              {register.isPending ? "Registering…" : "Register Server"}
            </button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}
