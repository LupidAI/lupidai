"use client"

/**
 * LeaseFeed — main lease display component.
 * Groups leases by status and shows TTL bars, agent names, and inline revoke confirmation.
 * Includes a search bar for filtering across large lease sets.
 */

import { useState, useMemo } from "react"
import { toast } from "sonner"
import type { LeaseRecord } from "@/lib/types"
import { LeaseTtlBar } from "./lease-ttl-bar"
import { BrandIcon } from "@/components/brand/brand-icon"
import { fmtRelative, fmtDateTime } from "@/lib/format"

interface LeaseFeedProps {
  leases: LeaseRecord[]
  selectedService: string | null
  now: Date
  agentNames: Record<string, string>
  onRevoke: (leaseId: string) => Promise<void>
  revoking: Set<string>
  /** Total leases on server — used to show truncation warning */
  total?: number
}

function StatusPill({ status, expiresAt, now }: { status: string; expiresAt: string; now: Date }) {
  const isExpired = status !== "revoked" && new Date(expiresAt).getTime() <= now.getTime()
  if (status === "revoked") {
    return (
      <span className="text-body px-1.5 py-0.5 rounded-full border border-rose-400/30 text-rose-400/80 font-medium">
        revoked
      </span>
    )
  }
  if (isExpired || status === "expired") {
    return (
      <span className="text-body px-1.5 py-0.5 rounded-full border border-border text-muted-foreground font-medium">
        expired
      </span>
    )
  }
  return (
    <span className="text-body px-1.5 py-0.5 rounded-full border border-teal-400/40 text-teal-400 font-medium">
      active
    </span>
  )
}

function SectionHeader({
  title,
  count,
  accent,
}: {
  title: string
  count: number
  accent?: "amber" | "muted"
}) {
  const accentClass =
    accent === "amber"
      ? "text-amber-400"
      : "text-muted-foreground"

  return (
    <div className="flex items-center gap-2 py-2 mb-1">
      <span className={`text-body font-semibold uppercase tracking-mono ${accentClass}`}>
        {title}
      </span>
      <span className="text-body text-fg-tertiary tabular-nums">({count})</span>
      <div className="flex-1 h-px bg-border/30" />
    </div>
  )
}

function copyToClipboard(text: string, successMsg = "Copied") {
  function legacyCopy(val: string) {
    try {
      const el = document.createElement("textarea")
      el.value = val
      el.style.cssText = "position:fixed;top:-9999px;left:-9999px;opacity:0"
      document.body.appendChild(el)
      el.select()
      const ok = document.execCommand("copy")
      document.body.removeChild(el)
      if (ok) toast.success(successMsg)
      else toast.error("Copy failed")
    } catch {
      toast.error("Copy failed")
    }
  }
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(
      () => toast.success(successMsg),
      () => legacyCopy(text),
    )
  } else {
    legacyCopy(text)
  }
}

function CopyButton({ text, testId }: { text: string; testId?: string }) {
  return (
    <button
      type="button"
      data-testid={testId}
      onClick={() => copyToClipboard(text)}
      className="opacity-0 group-hover:opacity-100 transition-opacity text-muted-foreground hover:text-foreground"
      aria-label="Copy lease ID"
      title="Copy lease ID"
    >
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
        <rect x="9" y="9" width="13" height="13" rx="2" />
        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
      </svg>
    </button>
  )
}

interface LeaseRowProps {
  lease: LeaseRecord
  now: Date
  agentNames: Record<string, string>
  showServiceName: boolean
  onRevoke: (leaseId: string) => Promise<void>
  isRevoking: boolean
}

function LeaseRow({
  lease,
  now,
  agentNames,
  showServiceName,
  onRevoke,
  isRevoking,
}: LeaseRowProps) {
  const [confirming, setConfirming] = useState(false)
  const nowMs = now.getTime()
  const isActive = lease.status === "active" && new Date(lease.expires_at).getTime() > nowMs
  const agentLabel = agentNames[lease.agent_id] ?? `${lease.agent_id.slice(0, 8)}…`

  async function handleRevoke() {
    try {
      await onRevoke(lease.lease_id)
      setConfirming(false)
    } catch {
      // error is handled by parent via toast
    }
  }

  return (
    <div
      data-testid={`lease-row-${lease.lease_id}`}
      className={`group relative rounded-lg border border-border bg-card hover:border-border/70 transition-colors p-3 space-y-2 ${
        !isActive ? "opacity-60" : ""
      }`}
    >
      {/* TTL bar at top */}
      <LeaseTtlBar
        expiresAt={lease.expires_at}
        issuedAt={lease.issued_at}
        status={lease.status}
        now={now}
        leaseId={lease.lease_id}
      />

      {/* Row body */}
      <div className="flex items-start justify-between gap-3">
        <div className="flex-1 min-w-0 space-y-1">
          {/* First line: agent name + service name */}
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-body font-medium text-foreground truncate" title={lease.agent_id}>
              {agentLabel}
            </span>
            {showServiceName && (
              <span className="text-body text-muted-foreground truncate inline-flex items-center gap-1.5">
                {/* Phase G — service_name often encodes the credential
                    backend ("aws-s3", "github-actions", "stripe-api").
                    BrandIcon detects and prefixes with the brand mark
                    so operators rotating creds spot AWS keys vs GitHub
                    keys at scan distance. */}
                <BrandIcon name={lease.service_name} size={12} className="shrink-0" />
                {lease.service_name}
              </span>
            )}
            <StatusPill status={lease.status} expiresAt={lease.expires_at} now={now} />
            <span className="text-body px-1.5 py-0.5 rounded bg-muted text-muted-foreground font-mono">
              {lease.cred_type.replace(/_/g, " ")}
            </span>
          </div>

          {/* Second line: lease ID + issued time */}
          <div className="flex items-center gap-2 flex-wrap">
            <span
              className="text-body font-mono text-fg-secondary"
              title={lease.lease_id}
            >
              {lease.lease_id.slice(0, 8)}
            </span>
            <CopyButton
              text={lease.lease_id}
              testId={`copy-lease-id-${lease.lease_id}`}
            />
            {/* Re-copyable SDK reference URI. Non-secret (just the lease_id),
                so it's safe to expose on every active row — the post-issue
                banner is no longer the only place to grab it. */}
            {isActive && (
              <button
                type="button"
                data-testid={`copy-lease-uri-${lease.lease_id}`}
                onClick={() =>
                  copyToClipboard(
                    `agentum://SECRET/${lease.lease_id}`,
                    "SDK URI copied",
                  )
                }
                className="text-body text-fg-tertiary hover:text-teal-400 transition-colors inline-flex items-center gap-1"
                title="Copy the agentum://SECRET/<lease_id> reference for the SDK (non-secret)"
              >
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
                </svg>
                Copy SDK URI
              </button>
            )}
            <span className="text-body text-fg-tertiary" title={fmtDateTime(lease.issued_at)}>
              issued {fmtRelative(lease.issued_at)}
            </span>
          </div>
        </div>

        {/* Revoke action */}
        {isActive && (
          <div className="shrink-0">
            {confirming ? null : (
              <button
                type="button"
                data-testid={`revoke-btn-${lease.lease_id}`}
                onClick={() => setConfirming(true)}
                disabled={isRevoking}
                className="opacity-0 group-hover:opacity-100 transition-opacity p-1.5 rounded hover:bg-rose-400/10 text-muted-foreground hover:text-rose-400"
                aria-label="Revoke lease"
                title="Revoke lease"
              >
                {isRevoking ? (
                  <svg
                    className="animate-spin"
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    aria-hidden="true"
                  >
                    <path d="M21 12a9 9 0 1 1-6.219-8.56" />
                  </svg>
                ) : (
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    aria-hidden="true"
                  >
                    <polyline points="3 6 5 6 21 6" />
                    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                  </svg>
                )}
              </button>
            )}
          </div>
        )}
      </div>

      {/* Inline revoke confirmation */}
      {confirming && (
        <div className="flex items-center gap-2 pt-1 border-t border-border/30">
          <span className="text-body text-muted-foreground">Revoke this lease?</span>
          <button
            type="button"
            data-testid={`revoke-confirm-${lease.lease_id}`}
            onClick={handleRevoke}
            disabled={isRevoking}
            className="text-body text-rose-400 hover:text-rose-300 font-medium transition-colors disabled:opacity-50"
          >
            {isRevoking ? "Revoking…" : "Revoke"}
          </button>
          <button
            type="button"
            data-testid={`revoke-cancel-${lease.lease_id}`}
            onClick={() => setConfirming(false)}
            className="text-body text-muted-foreground hover:text-foreground transition-colors"
          >
            Cancel
          </button>
        </div>
      )}
    </div>
  )
}

export function LeaseFeed({
  leases,
  selectedService,
  now,
  agentNames,
  onRevoke,
  revoking,
  total,
}: LeaseFeedProps) {
  const [olderExpanded, setOlderExpanded] = useState(false)
  const [feedSearch, setFeedSearch] = useState("")

  const nowMs = now.getTime()
  const oneHourMs = 60 * 60 * 1000
  const oneDayMs = 24 * oneHourMs

  // Memoize all bucket computations — prevents recomputation on unrelated re-renders
  const { filtered, expiringSoon, activeNotSoon, expiredToday, older } = useMemo(() => {
    // Pre-parse all dates once — avoids 6x repeated new Date() per lease across filter passes
    const withMs = leases.map((l) => ({
      lease: l,
      expiresMs: new Date(l.expires_at).getTime(),
      issuedMs: new Date(l.issued_at).getTime(),
    }))

    // 1. Filter by selected service
    const byService = selectedService
      ? withMs.filter(({ lease }) => lease.service_name === selectedService)
      : withMs

    // 2. Filter by search query (service name, agent name, or lease ID prefix)
    const filteredMs = feedSearch.trim()
      ? byService.filter(({ lease }) => {
          const q = feedSearch.toLowerCase()
          const agentName = (agentNames[lease.agent_id] ?? "").toLowerCase()
          return (
            lease.service_name.toLowerCase().includes(q) ||
            agentName.includes(q) ||
            lease.lease_id.toLowerCase().startsWith(q)
          )
        })
      : byService

    // 3. Bucket by urgency / age — all comparisons use pre-parsed ints
    const active = filteredMs.filter(
      ({ lease, expiresMs }) => lease.status === "active" && expiresMs > nowMs
    )
    const expiringSoon = active
      .filter(({ expiresMs }) => expiresMs - nowMs < oneHourMs)
      .map(({ lease }) => lease)
    const activeNotSoon = active
      .filter(({ expiresMs }) => expiresMs - nowMs >= oneHourMs)
      .map(({ lease }) => lease)
    const expiredToday = filteredMs
      .filter(({ lease, expiresMs, issuedMs }) => {
        if (lease.status === "active" && expiresMs > nowMs) return false
        return nowMs - issuedMs < oneDayMs
      })
      .map(({ lease }) => lease)
    const older = filteredMs
      .filter(({ lease, expiresMs, issuedMs }) => {
        if (lease.status === "active" && expiresMs > nowMs) return false
        return nowMs - issuedMs >= oneDayMs
      })
      .map(({ lease }) => lease)

    return {
      filtered: filteredMs.map(({ lease }) => lease),
      expiringSoon,
      activeNotSoon,
      expiredToday,
      older,
    }
  }, [leases, selectedService, nowMs, oneHourMs, oneDayMs, feedSearch, agentNames])

  const showServiceName = selectedService === null
  const isTruncated = typeof total === "number" && total > leases.length

  if (filtered.length === 0 && !feedSearch) {
    return (
      <div
        data-testid="lease-feed"
        className="flex flex-col items-center justify-center py-20 text-center"
      >
        <div
          className="w-12 h-12 rounded-xl flex items-center justify-center mb-4"
          style={{ background: "hsl(166 60% 45% / 0.1)" }}
        >
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="hsl(166, 60%, 45%)" strokeWidth="1.5" aria-hidden="true">
            <circle cx="8" cy="15" r="4" />
            <path d="M12 15h8M19 12v6M16 12v6" />
          </svg>
        </div>
        <p className="text-sm font-medium text-fg-secondary">
          {selectedService
            ? `No leases issued for ${selectedService}`
            : "No credential leases issued yet"}
        </p>
        <p className="text-xs text-muted-foreground mt-1">
          {selectedService
            ? "Issue a lease to give an agent access to this service."
            : "Issue a lease to provide an agent with short-lived service access."}
        </p>
        {!selectedService && (
          <p className="text-body text-fg-tertiary mt-3">
            Press <kbd className="px-1.5 py-0.5 rounded bg-muted/60 font-mono text-body">N</kbd> to issue a lease
          </p>
        )}
      </div>
    )
  }

  return (
    <div data-testid="lease-feed" className="space-y-4">
      {/* Search bar */}
      <div className="relative">
        <svg
          width="13"
          height="13"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-tertiary"
          aria-hidden="true"
        >
          <circle cx="11" cy="11" r="8" />
          <line x1="21" y1="21" x2="16.65" y2="16.65" />
        </svg>
        <input
          data-testid="feed-search"
          type="text"
          value={feedSearch}
          onChange={(e) => setFeedSearch(e.target.value)}
          placeholder="Search by service, agent, or lease ID…"
          className="w-full pl-8 pr-8 py-2 text-sm rounded-lg border border-border bg-background/60 outline-none focus:border-teal-400/40 transition-colors placeholder:text-fg-tertiary"
        />
        {feedSearch && (
          <button
            type="button"
            onClick={() => setFeedSearch("")}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-fg-tertiary hover:text-fg-secondary"
            aria-label="Clear search"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
            </svg>
          </button>
        )}
      </div>

      {/* Truncation warning */}
      {isTruncated && !feedSearch && (
        <div className="flex items-center gap-2 px-3 py-2 rounded-lg border border-amber-400/20 text-body text-amber-400/90" style={{ background: "hsl(38 92% 50% / 0.06)" }}>
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
            <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
          </svg>
          Showing {leases.length} of {total} total leases — use search or service filter to narrow results
        </div>
      )}

      {/* No search results */}
      {filtered.length === 0 && feedSearch && (
        <div className="flex flex-col items-center py-10 text-center">
          <p className="text-sm text-muted-foreground">No leases match &quot;{feedSearch}&quot;</p>
          <button
            type="button"
            onClick={() => setFeedSearch("")}
            className="text-body text-teal-400 hover:text-teal-300 mt-2 transition-colors"
          >
            Clear search
          </button>
        </div>
      )}

      {/* Expiring soon — shown first if exists */}
      {expiringSoon.length > 0 && (
        <div>
          <SectionHeader title="Expiring soon" count={expiringSoon.length} accent="amber" />
          <div className="space-y-2">
            {expiringSoon.map((lease) => (
              <LeaseRow
                key={lease.lease_id}
                lease={lease}
                now={now}
                agentNames={agentNames}
                showServiceName={showServiceName}
                onRevoke={onRevoke}
                isRevoking={revoking.has(lease.lease_id)}
              />
            ))}
          </div>
        </div>
      )}

      {/* Active leases */}
      {activeNotSoon.length > 0 && (
        <div>
          <SectionHeader title="Active" count={activeNotSoon.length} />
          <div className="space-y-2">
            {activeNotSoon.map((lease) => (
              <LeaseRow
                key={lease.lease_id}
                lease={lease}
                now={now}
                agentNames={agentNames}
                showServiceName={showServiceName}
                onRevoke={onRevoke}
                isRevoking={revoking.has(lease.lease_id)}
              />
            ))}
          </div>
        </div>
      )}

      {/* Expired today */}
      {expiredToday.length > 0 && (
        <div>
          <SectionHeader title="Expired today" count={expiredToday.length} accent="muted" />
          <div className="space-y-2">
            {expiredToday.map((lease) => (
              <LeaseRow
                key={lease.lease_id}
                lease={lease}
                now={now}
                agentNames={agentNames}
                showServiceName={showServiceName}
                onRevoke={onRevoke}
                isRevoking={revoking.has(lease.lease_id)}
              />
            ))}
          </div>
        </div>
      )}

      {/* Older — collapsed by default */}
      {older.length > 0 && (
        <div>
          <button
            type="button"
            onClick={() => setOlderExpanded((v) => !v)}
            className="flex items-center gap-2 py-2 mb-1 w-full text-left group"
          >
            <span className="text-body font-semibold uppercase tracking-mono text-muted-foreground">
              Older
            </span>
            <span className="text-body text-fg-tertiary tabular-nums">({older.length})</span>
            <div className="flex-1 h-px bg-border/30" />
            <svg
              className={`w-3.5 h-3.5 text-muted-foreground transition-transform ${olderExpanded ? "rotate-180" : ""}`}
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              aria-hidden="true"
            >
              <polyline points="6 9 12 15 18 9" />
            </svg>
          </button>
          {olderExpanded && (
            <div className="space-y-2">
              {older.map((lease) => (
                <LeaseRow
                  key={lease.lease_id}
                  lease={lease}
                  now={now}
                  agentNames={agentNames}
                  showServiceName={showServiceName}
                  onRevoke={onRevoke}
                  isRevoking={revoking.has(lease.lease_id)}
                />
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
