"use client"

/**
 * IssueLeasePanel — inline slide-down panel for issuing a credential lease.
 * Slides in from above. NOT a modal dialog.
 */

import { useState, useRef, useEffect } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api } from "@/lib/api"
import { AgentChip } from "@/components/agent-chip"

const DURATIONS = [
  { label: "1h", value: "1h", ttlSeconds: 3600 },
  { label: "8h", value: "8h", ttlSeconds: 28800 },
  { label: "24h", value: "24h", ttlSeconds: 86400 },
  { label: "7d", value: "7d", ttlSeconds: 604800 },
  // Non-expiring: a long-lived service credential that never auto-expires.
  // Revoke it explicitly to stop it.
  { label: "Never", value: "never", ttlSeconds: null },
] as const

type Duration = (typeof DURATIONS)[number]["value"]

const SERVICE_NAME_RE = /^[a-zA-Z0-9._-]+$/
function isValidServiceName(v: string): boolean {
  return v.trim().length > 0 && SERVICE_NAME_RE.test(v.trim())
}

export interface IssueLeaseData {
  lease_id: string
  value: string
  service_name: string
  expires_at: string
  non_expiring?: boolean
}

interface IssueLeasePanelProps {
  wsId: string
  pId: string
  open: boolean
  onClose: () => void
  preselectedService?: string
  /** Fixed project agent id (one project = one agent). */
  agentId: string
  /** Display name for the fixed agent; falls back to the short id. */
  agentName?: string
  existingServices?: string[]
  onSuccess: (data: IssueLeaseData) => void
}

export function IssueLeasePanel({
  wsId,
  pId,
  open,
  onClose,
  preselectedService,
  agentId,
  agentName,
  existingServices = [],
  onSuccess,
}: IssueLeasePanelProps) {
  const qc = useQueryClient()
  const [serviceName, setServiceName] = useState("")
  const [duration, setDuration] = useState<Duration>("8h")
  const [showSuggestions, setShowSuggestions] = useState(false)
  const submittingRef = useRef(false)

  // Pre-fill service when provided, and reset on close
  useEffect(() => {
    if (!open) {
      setServiceName("")
      setDuration("8h")
      setShowSuggestions(false)
    } else if (preselectedService) {
      setServiceName(preselectedService)
    }
  }, [open, preselectedService])

  const issue = useMutation({
    mutationFn: () => {
      const selected = DURATIONS.find((d) => d.value === duration)
      const nonExpiring = selected?.ttlSeconds == null
      return api.vault.issue(wsId, pId, agentId.trim(), serviceName.trim(), {
        ttlSeconds: nonExpiring ? undefined : selected?.ttlSeconds ?? undefined,
        nonExpiring,
      })
    },
    onSuccess: (data) => {
      const shortId = data.lease_id?.slice(0, 8)
      toast.success(
        data.non_expiring
          ? `Non-expiring lease ${shortId}… issued for ${serviceName.trim()}`
          : `Lease ${shortId}… issued for ${serviceName.trim()}`
      )
      qc.invalidateQueries({ queryKey: ["vault-leases"], exact: false })
      onSuccess({
        lease_id: data.lease_id,
        value: data.value,
        service_name: serviceName.trim(),
        expires_at: data.expires_at,
        non_expiring: data.non_expiring,
      })
      onClose()
    },
    onError: (e: Error) => {
      // The backend returns a raw 404 ("no active credential for agent=…
      // service=…") when issuing against a service with no stored credential.
      // Translate it into an actionable instruction instead of leaking the
      // internal phrasing — the operator must store a credential first.
      const raw = e.message ?? ""
      const isMissingCred =
        /no active credential/i.test(raw) || /404/.test(raw)
      toast.error(
        isMissingCred
          ? `No stored credential for "${serviceName.trim()}" — store one first.`
          : raw,
      )
    },
  })

  const serviceNameValid = isValidServiceName(serviceName)
  const canSubmit = !!agentId && serviceNameValid && !issue.isPending

  function handleSubmit() {
    if (submittingRef.current || !canSubmit) return
    submittingRef.current = true
    issue.mutate(undefined, { onSettled: () => { submittingRef.current = false } })
  }

  const suggestions = existingServices.filter((s) =>
    s.toLowerCase().includes(serviceName.toLowerCase()) && s !== serviceName
  )

  return (
    <div
      data-testid="issue-lease-panel"
      className="overflow-hidden transition-all duration-300 ease-out"
      style={{
        maxHeight: open ? "480px" : "0px",
        opacity: open ? 1 : 0,
        transform: open ? "translateY(0)" : "translateY(-8px)",
      }}
    >
      <div className="mx-6 mb-4 rounded-xl border border-border bg-card shadow-lg">
        {/* Panel header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-border">
          <div>
            <h2 className="text-sm font-semibold">Issue Credential Lease</h2>
            <p className="text-body text-muted-foreground mt-0.5">
              Grant an agent short-lived access to a service credential
            </p>
          </div>
          <button
            type="button"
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
          {/* Governance note — issuing is immediate (no approval), unlike
              storing a credential which may route through Revisions. */}
          <p
            data-testid="issue-governance-note"
            className="flex items-start gap-1.5 text-body text-fg-secondary"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="mt-0.5 shrink-0" aria-hidden="true">
              <circle cx="12" cy="12" r="10" /><line x1="12" y1="16" x2="12" y2="12" /><line x1="12" y1="8" x2="12.01" y2="8" />
            </svg>
            Leases issue immediately — no approval step. Revoke to stop access.
          </p>

          {/* Fixed project agent (one project = one agent) */}
          <div className="space-y-1.5">
            <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
              Agent
            </label>
            <AgentChip
              agentId={agentId}
              agentName={agentName}
              data-testid="issue-agent-picker"
              className="sm:w-full"
            />
          </div>

          {/* Service name with autocomplete */}
          <div className="space-y-1.5">
            <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
              Service Name
            </label>
            <div className="relative">
              <input
                data-testid="issue-service-name"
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

          {/* Duration selector */}
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <label className="text-body font-medium text-muted-foreground uppercase tracking-mono">
                Lease Duration
              </label>
              <span className="text-body text-fg-tertiary italic">
                {duration === "never"
                  ? "never expires — revoke to stop"
                  : "applied to the issued lease"}
              </span>
            </div>
            <div className="flex gap-2">
              {DURATIONS.map((d) => (
                <button
                  key={d.value}
                  type="button"
                  data-testid={`issue-duration-${d.value}`}
                  onClick={() => setDuration(d.value)}
                  className={`px-4 py-2 text-sm font-medium rounded-md border transition-all ${
                    duration === d.value
                      ? "border-teal-400/60 bg-teal-400/10 text-teal-400"
                      : "border-border hover:border-fg-tertiary/40 text-muted-foreground hover:text-foreground hover:bg-muted/30"
                  }`}
                >
                  {d.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 px-5 py-4 border-t border-border">
          <button
            type="button"
            data-testid="issue-cancel-btn"
            onClick={onClose}
            className="px-4 py-2 text-sm rounded-md border border-border hover:bg-muted/40 transition-colors text-muted-foreground hover:text-foreground"
          >
            Cancel
          </button>
          <button
            type="button"
            data-testid="issue-submit-btn"
            onClick={handleSubmit}
            disabled={!canSubmit}
            className="px-4 py-2 text-sm font-medium rounded-md bg-teal-500 hover:bg-teal-400 text-black transition-colors disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-1.5"
          >
            {issue.isPending ? (
              <>
                <svg className="animate-spin w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                  <path d="M21 12a9 9 0 1 1-6.219-8.56" />
                </svg>
                Issuing…
              </>
            ) : (
              "Issue Lease"
            )}
          </button>
        </div>
      </div>
    </div>
  )
}
