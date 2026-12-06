"use client"

/**
 * StoreCredentialPanel — inline slide-down panel for storing a credential.
 * Slides in from the top when open. NOT a modal dialog.
 */

import { useState, useRef, useEffect } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api } from "@/lib/api"
import { AgentChip } from "@/components/agent-chip"
import {
  handleProposalOutcome,
  isProposalOutcome,
} from "@/hooks/use-proposal-outcome-toast"

const CRED_TYPES = [
  { value: "api_key", label: "API Key", icon: "key" },
  { value: "oauth2", label: "OAuth 2", icon: "oauth" },
  { value: "certificate", label: "Certificate", icon: "cert" },
  { value: "password", label: "Password", icon: "lock" },
  { value: "token", label: "Token", icon: "token" },
] as const

type CredType = (typeof CRED_TYPES)[number]["value"]

const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]+$/
function isValidServiceName(v: string): boolean {
  return v.trim().length > 0 && SERVICE_NAME_RE.test(v.trim())
}

function CredTypeIcon({ type }: { type: string }) {
  switch (type) {
    case "key":
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <circle cx="8" cy="15" r="4" />
          <path d="M12 15h8M19 12v6M16 12v6" />
        </svg>
      )
    case "oauth":
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <circle cx="12" cy="12" r="10" />
          <circle cx="12" cy="12" r="4" />
        </svg>
      )
    case "cert":
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <rect x="9" y="3" width="6" height="2" />
          <path d="M4 7h16v14H4z" />
          <line x1="9" y1="12" x2="15" y2="12" />
          <line x1="9" y1="15" x2="13" y2="15" />
        </svg>
      )
    case "lock":
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <rect x="5" y="11" width="14" height="11" rx="2" />
          <path d="M8 11V7a4 4 0 0 1 8 0v4" />
        </svg>
      )
    case "token":
      return (
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <polyline points="8 5 16 12 8 19" />
        </svg>
      )
    default:
      return null
  }
}

interface StoreCredentialPanelProps {
  wsId: string
  pId: string
  open: boolean
  onClose: () => void
  /** Fixed project agent id (one project = one agent). */
  agentId: string
  /** Display name for the fixed agent; falls back to the short id. */
  agentName?: string
  onSuccess: () => void
  existingServices?: string[]
}

export function StoreCredentialPanel({
  wsId,
  pId,
  open,
  onClose,
  agentId,
  agentName,
  onSuccess,
  existingServices = [],
}: StoreCredentialPanelProps) {
  const qc = useQueryClient()
  const [serviceName, setServiceName] = useState("")
  const [credType, setCredType] = useState<CredType>("api_key")
  const [secretValue, setSecretValue] = useState("")
  const [showSecret, setShowSecret] = useState(false)
  const [showSuggestions, setShowSuggestions] = useState(false)
  const submittingRef = useRef(false)

  // Reset form on close
  useEffect(() => {
    if (!open) {
      setServiceName("")
      setCredType("api_key")
      setSecretValue("")
      setShowSecret(false)
      setShowSuggestions(false)
    }
  }, [open])

  const store = useMutation({
    mutationFn: () =>
      api.vault.store(wsId, pId, agentId.trim(), serviceName.trim(), secretValue, credType),
    onSuccess: (raw) => {
      // Z31-FE — `POST /vault/credentials` now routes through Revisions.
      // The applied-live envelope still carries the legacy `cred_id` in
      // the merged detail; pull it out opportunistically so the toast
      // can include the credential short-id like the pre-Revisions UI.
      const credId =
        raw && typeof raw === "object" && "cred_id" in raw
          ? (raw as { cred_id?: unknown }).cred_id
          : undefined
      const credSuffix =
        typeof credId === "string" ? ` (${credId.slice(0, 8)}…)` : ""
      const service = serviceName.trim()

      if (!isProposalOutcome(raw)) {
        // Pre-Revisions response shape — keep the existing toast text
        // (including the credential id) so this surface degrades
        // gracefully against an older backend.
        toast.success(`Credential stored for ${service}${credSuffix}`)
        qc.invalidateQueries({ queryKey: ["vault-leases"], exact: false })
        onSuccess()
        onClose()
        return
      }

      handleProposalOutcome(raw, {
        wsId,
        pId,
        verbApplied: `Credential stored for ${service}${credSuffix}`,
        verbQueued: `Credential for ${service} submitted for approval`,
        onApplied: () => {
          qc.invalidateQueries({ queryKey: ["vault-leases"], exact: false })
          onSuccess()
          onClose()
        },
        // Close the panel either way so the operator isn't stuck on a
        // form that already shipped its draft.
        onQueued: () => {
          onSuccess()
          onClose()
        },
      })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const serviceNameValid = isValidServiceName(serviceName)
  const secretStrength = secretValue.length === 0 ? 0 : secretValue.length < 12 ? 1 : secretValue.length < 24 ? 2 : 3
  const canSubmit = !!agentId && serviceNameValid && secretValue.length > 0 && !store.isPending

  function handleSubmit() {
    if (submittingRef.current || !canSubmit) return
    submittingRef.current = true
    store.mutate(undefined, { onSettled: () => { submittingRef.current = false } })
  }

  const suggestions = existingServices.filter((s) =>
    s.toLowerCase().includes(serviceName.toLowerCase()) && s !== serviceName
  )

  const strengthColors = ["", "bg-rose-400", "bg-amber-400", "bg-teal-400"]
  const strengthLabels = ["", "Weak", "Fair", "Strong"]

  return (
    <div
      data-testid="store-credential-panel"
      className="overflow-hidden transition-all duration-300 ease-out"
      style={{
        maxHeight: open ? "600px" : "0px",
        opacity: open ? 1 : 0,
        transform: open ? "translateY(0)" : "translateY(-8px)",
      }}
    >
      <div className="mx-6 mb-4 rounded-xl border border-border bg-card shadow-lg">
        {/* Panel header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-border">
          <div>
            <h2 className="text-sm font-semibold">Store Encrypted Credential</h2>
            <p className="text-body text-muted-foreground mt-0.5">
              AES-256-GCM encrypted at rest · never logged
            </p>
          </div>
          <button
            type="button"
            data-testid="store-close-btn"
            onClick={onClose}
            className="p-1.5 rounded hover:bg-muted/60 text-muted-foreground hover:text-foreground transition-colors"
            aria-label="Close panel"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18" />
              <line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* Governance note — storing routes through Revisions and may return
              `queued_awaiting_approval`, unlike issuing a lease which is
              immediate. Surfaces the asymmetry up front. */}
          <p
            data-testid="store-governance-note"
            className="flex items-start gap-1.5 text-body text-fg-secondary"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="mt-0.5 shrink-0" aria-hidden="true">
              <circle cx="12" cy="12" r="10" /><line x1="12" y1="16" x2="12" y2="12" /><line x1="12" y1="8" x2="12.01" y2="8" />
            </svg>
            Storing may require approval — it routes through Revisions and can be queued.
          </p>

          {/* Fixed project agent (one project = one agent) */}
          <div className="space-y-1.5">
            <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
              Agent
            </label>
            <AgentChip
              agentId={agentId}
              agentName={agentName}
              data-testid="store-agent-picker"
              className="sm:w-full"
            />
          </div>

          {/* Service name */}
          <div className="space-y-1.5">
            <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
              Service Name
            </label>
            <div className="relative">
              <input
                data-testid="store-service-name"
                type="text"
                value={serviceName}
                onChange={(e) => {
                  setServiceName(e.target.value)
                  setShowSuggestions(true)
                }}
                onBlur={() => setTimeout(() => setShowSuggestions(false), 150)}
                placeholder="e.g. stripe-api, github-token"
                className={`w-full px-3 py-2 text-sm rounded-md border bg-background outline-none transition-colors placeholder:text-fg-tertiary ${
                  serviceName && !serviceNameValid
                    ? "border-rose-400/60 focus:border-rose-400"
                    : "border-border focus:border-teal-400/60"
                }`}
              />
              {serviceName && !serviceNameValid && (
                <p className="text-body text-rose-400 mt-1">
                  Letters, numbers, hyphens, dots and underscores only
                </p>
              )}
              {/* Autocomplete suggestions */}
              {showSuggestions && suggestions.length > 0 && (
                <ul className="absolute z-20 top-full left-0 right-0 mt-1 rounded-md border border-border bg-popover shadow-md overflow-hidden">
                  {suggestions.slice(0, 5).map((s) => (
                    <li
                      key={s}
                      onMouseDown={() => {
                        setServiceName(s)
                        setShowSuggestions(false)
                      }}
                      className="px-3 py-2 text-sm cursor-pointer hover:bg-muted/40"
                    >
                      {s}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Credential type selector */}
          <div className="space-y-1.5">
            <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
              Credential Type
            </label>
            <div className="grid grid-cols-5 gap-2">
              {CRED_TYPES.map((ct) => (
                <button
                  key={ct.value}
                  type="button"
                  data-testid={`store-cred-type-${ct.value}`}
                  onClick={() => setCredType(ct.value)}
                  className={`flex flex-col items-center gap-1.5 p-2.5 rounded-lg border transition-all text-center ${
                    credType === ct.value
                      ? "border-teal-400/60 bg-teal-400/8 text-teal-400"
                      : "border-border hover:border-fg-tertiary/40 hover:bg-muted/30 text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <CredTypeIcon type={ct.icon} />
                  <span className="text-body font-medium leading-tight">{ct.label}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Secret value */}
          <div className="space-y-1.5">
            <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
              Secret Value
            </label>
            <div className="relative">
              <input
                data-testid="store-secret-value"
                type={showSecret ? "text" : "password"}
                value={secretValue}
                onChange={(e) => setSecretValue(e.target.value)}
                placeholder="Paste your secret here…"
                className="w-full px-3 py-2 pr-10 text-sm rounded-md border border-border bg-background outline-none focus:border-teal-400/60 transition-colors placeholder:text-fg-tertiary"
              />
              <button
                type="button"
                onClick={() => setShowSecret((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
                aria-label={showSecret ? "Hide secret" : "Show secret"}
              >
                {showSecret ? (
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                    <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" />
                    <line x1="1" y1="1" x2="23" y2="23" />
                  </svg>
                ) : (
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                    <circle cx="12" cy="12" r="3" />
                  </svg>
                )}
              </button>
            </div>

            {/* Strength meter */}
            {secretValue.length > 0 && (
              <div className="flex items-center gap-2 mt-1">
                <div className="flex gap-1">
                  {[1, 2, 3].map((level) => (
                    <div
                      key={level}
                      className={`h-1 w-8 rounded-full transition-colors ${
                        secretStrength >= level
                          ? strengthColors[secretStrength]
                          : "bg-muted/40"
                      }`}
                    />
                  ))}
                </div>
                <span className="text-body text-muted-foreground">
                  {strengthLabels[secretStrength]}
                </span>
              </div>
            )}

            <p className="text-body text-fg-secondary">
              Stored AES-256-GCM encrypted. Never logged.
            </p>
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 px-5 py-4 border-t border-border">
          <button
            type="button"
            data-testid="store-cancel-btn"
            onClick={onClose}
            className="px-4 py-2 text-sm rounded-md border border-border hover:bg-muted/40 transition-colors text-muted-foreground hover:text-foreground"
          >
            Cancel
          </button>
          <button
            type="button"
            data-testid="store-submit-btn"
            onClick={handleSubmit}
            disabled={!canSubmit}
            className="px-4 py-2 text-sm font-medium rounded-md bg-teal-500 hover:bg-teal-400 text-black transition-colors disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-1.5"
          >
            {store.isPending ? (
              <>
                <svg className="animate-spin w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                  <path d="M21 12a9 9 0 1 1-6.219-8.56" />
                </svg>
                Storing…
              </>
            ) : (
              "Store Credential"
            )}
          </button>
        </div>
      </div>
    </div>
  )
}
