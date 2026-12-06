"use client"

/**
 * CredentialRail — left sidebar rail showing services grouped from leases.
 *
 * Scalability design:
 * - useMemo keyed to [leases, nowMs] — clock ticks don't rebuild unless leases change
 * - Dates parsed once per lease, not per filter pass
 * - credTypes tracked as Set per service — no silent first-one-wins truncation
 * - Sort: expiring-soon → active → 0-active, alphabetical within each tier
 *
 * UX design:
 * - Amber dot on services with leases expiring <1h (urgency signalling at a glance)
 * - "0 active" replaced with muted total count (removes noise, keeps context)
 * - Issue "+" button visible at reduced opacity always (not hover-only/opacity-0)
 * - Search appears at ≥8 services (Hick's Law threshold)
 */

import { useState, useMemo } from "react"
import type { LeaseRecord, CredentialRecord } from "@/lib/types"
import { ServiceSigil } from "./service-sigil"

interface CredentialRailProps {
  leases: LeaseRecord[]
  /**
   * Stored credentials (metadata only — no secret value). A service that has a
   * stored credential but NO lease must still appear in the rail; deriving the
   * rail from leases alone hid freshly-stored secrets entirely.
   */
  credentials?: CredentialRecord[]
  selectedService: string | null
  onSelectService: (service: string | null) => void
  now: Date
  agentNames: Record<string, string>
  onIssue: (service: string) => void
  isTruncated?: boolean
}

interface ServiceSummary {
  name: string
  credTypes: Set<string>
  activeCount: number
  totalCount: number
  hasExpiringSoon: boolean
  /** True when a stored credential exists for this service. */
  hasCredential: boolean
  /** True when no lease has ever been issued (stored-but-unleased). */
  leaseless: boolean
}

function slugify(name: string): string {
  return name.replace(/[\s.]+/g, "-").toLowerCase()
}

function credTypeLabel(types: Set<string>): string {
  if (types.size === 0) return ""
  if (types.size === 1) return Array.from(types)[0].replace(/_/g, " ")
  if (types.size === 2) return Array.from(types).map((t) => t.replace(/_/g, " ")).join(" · ")
  return `${types.size} types`
}

export function CredentialRail({
  leases,
  credentials = [],
  selectedService,
  onSelectService,
  now,
  onIssue,
  isTruncated = false,
}: CredentialRailProps) {
  const [railSearch, setRailSearch] = useState("")
  const nowMs = now.getTime()
  const oneHourMs = 60 * 60 * 1000

  // Build per-service summaries — dates parsed once per lease, not per filter
  const { services, totalActiveAll } = useMemo(() => {
    const serviceMap = new Map<string, ServiceSummary>()
    let totalActive = 0

    for (const lease of leases) {
      const expiresMs = new Date(lease.expires_at).getTime()
      const isActive = lease.status === "active" && expiresMs > nowMs
      const isExpiringSoon = isActive && expiresMs - nowMs < oneHourMs
      if (isActive) totalActive++

      const existing = serviceMap.get(lease.service_name)
      if (existing) {
        existing.totalCount++
        existing.credTypes.add(lease.cred_type)
        if (isActive) existing.activeCount++
        if (isExpiringSoon) existing.hasExpiringSoon = true
      } else {
        serviceMap.set(lease.service_name, {
          name: lease.service_name,
          credTypes: new Set([lease.cred_type]),
          activeCount: isActive ? 1 : 0,
          totalCount: 1,
          hasExpiringSoon: isExpiringSoon,
          hasCredential: false,
          leaseless: false,
        })
      }
    }

    // Fold in stored credentials. A service that has a credential but no lease
    // is "stored-but-unleased" — it MUST surface so the operator can see it and
    // issue against it. Mark every matched service as credential-backed.
    for (const cred of credentials) {
      const existing = serviceMap.get(cred.service_name)
      if (existing) {
        existing.hasCredential = true
        existing.credTypes.add(cred.cred_type)
      } else {
        serviceMap.set(cred.service_name, {
          name: cred.service_name,
          credTypes: new Set(cred.cred_type ? [cred.cred_type] : []),
          activeCount: 0,
          totalCount: 0,
          hasExpiringSoon: false,
          hasCredential: true,
          leaseless: true,
        })
      }
    }

    // 3-tier sort: expiring-soon → active → 0-active, alpha within each tier
    const sorted = Array.from(serviceMap.values()).sort((a, b) => {
      if (a.hasExpiringSoon !== b.hasExpiringSoon) return a.hasExpiringSoon ? -1 : 1
      const aActive = a.activeCount > 0
      const bActive = b.activeCount > 0
      if (aActive !== bActive) return aActive ? -1 : 1
      return a.name.localeCompare(b.name)
    })

    return { services: sorted, totalActiveAll: totalActive }
  }, [leases, credentials, nowMs, oneHourMs])

  // Filter by rail search query
  const visibleServices = useMemo(() => {
    if (!railSearch.trim()) return services
    const q = railSearch.toLowerCase()
    return services.filter((s) => s.name.toLowerCase().includes(q))
  }, [services, railSearch])

  const showSearch = services.length > 8

  return (
    <div
      data-testid="credential-rail"
      className="w-[264px] shrink-0 flex flex-col border-r border-border overflow-hidden"
    >
      {/* ── Sticky header — never scrolls away ── */}
      <div className="shrink-0 bg-background">
        {/* "All services" item */}
        <button
          type="button"
          data-testid="service-all"
          onClick={() => onSelectService(null)}
          className={`w-full flex items-center gap-3 px-4 py-3 text-left transition-colors border-l-2 hover:bg-muted/30 ${
            selectedService === null
              ? "border-teal-400 bg-teal-400/5 text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground"
          }`}
        >
          {/* All-services icon */}
          <div
            className="w-7 h-7 rounded-md shrink-0 flex items-center justify-center"
            style={{ background: "hsl(166 60% 45% / 0.12)" }}
          >
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">
              <rect x="1" y="1" width="5" height="5" rx="1" fill="hsl(166, 60%, 45%)" fillOpacity="0.85" />
              <rect x="8" y="1" width="5" height="5" rx="1" fill="hsl(166, 60%, 45%)" fillOpacity="0.5" />
              <rect x="1" y="8" width="5" height="5" rx="1" fill="hsl(166, 60%, 45%)" fillOpacity="0.5" />
              <rect x="8" y="8" width="5" height="5" rx="1" fill="hsl(166, 60%, 45%)" fillOpacity="0.85" />
            </svg>
          </div>

          <div className="flex-1 min-w-0">
            <div className="text-body font-semibold truncate">All services</div>
            <div className="text-body text-muted-foreground tabular-nums">
              {services.length} service{services.length !== 1 ? "s" : ""}
            </div>
          </div>

          {totalActiveAll > 0 && (
            <span
              className="text-body font-mono tabular-nums px-1.5 py-0.5 rounded-full bg-teal-400/15 text-teal-400 shrink-0"
              title={isTruncated ? "Count reflects visible window only — actual total may be higher" : undefined}
            >
              {isTruncated ? "≥" : ""}{totalActiveAll}
            </span>
          )}
        </button>

        {/* Divider */}
        <div className="mx-4 border-t border-border/30" />

        {/* Search — pinned here so it never scrolls away */}
        {showSearch && (
          <div className="px-3 py-2">
            <div className="relative">
              <svg
                width="12"
                height="12"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-tertiary"
                aria-hidden="true"
              >
                <circle cx="11" cy="11" r="8" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
              <input
                data-testid="rail-search"
                type="text"
                value={railSearch}
                onChange={(e) => setRailSearch(e.target.value)}
                placeholder="Filter services…"
                className="w-full pl-7 pr-3 py-1.5 text-body rounded-md border border-border bg-background/60 outline-none focus:border-teal-400/40 transition-colors placeholder:text-fg-tertiary"
              />
              {railSearch && (
                <button
                  type="button"
                  onClick={() => setRailSearch("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-tertiary hover:text-fg-secondary"
                  aria-label="Clear search"
                >
                  <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                    <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
                  </svg>
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* ── Scrollable service list ── */}
      {services.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-10 px-4 text-center">
          <div className="text-body text-muted-foreground">No credentials stored yet</div>
          <div className="text-body text-fg-tertiary mt-1">
            Press <kbd className="px-1 py-0.5 rounded bg-muted/60 font-mono text-body">S</kbd> to store a credential
          </div>
        </div>
      ) : visibleServices.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-8 px-4 text-center">
          <div className="text-body text-muted-foreground">No match for &ldquo;{railSearch}&rdquo;</div>
        </div>
      ) : (
        <div className="flex-1 overflow-y-auto">
          {visibleServices.map((svc) => {
            const isSelected = selectedService === svc.name
            const slug = slugify(svc.name)

            return (
              <div
                key={svc.name}
                data-testid={`service-item-${slug}`}
                className={`group relative flex items-center gap-3 px-4 py-3 cursor-pointer transition-colors border-l-2 ${
                  isSelected
                    ? "border-teal-400 bg-teal-400/5"
                    : "border-transparent hover:bg-muted/30"
                }`}
                onClick={() => onSelectService(isSelected ? null : svc.name)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault()
                    onSelectService(isSelected ? null : svc.name)
                  }
                }}
              >
                <ServiceSigil name={svc.name} size={28} className="shrink-0" />

                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-1.5">
                    {/* Amber urgency dot — visible only when a lease is expiring soon */}
                    {svc.hasExpiringSoon && (
                      <span
                        className="inline-block w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0"
                        title="Has leases expiring within 1 hour"
                        aria-label="Expiring soon"
                      />
                    )}
                    <div
                      className={`text-body font-semibold truncate ${
                        isSelected ? "text-foreground" : "text-fg-secondary"
                      }`}
                      title={svc.name}
                    >
                      {svc.name}
                    </div>
                  </div>
                  <div className="text-body text-muted-foreground mt-0.5 truncate">
                    {credTypeLabel(svc.credTypes)}
                  </div>
                </div>

                {/* Right side: active count, or "stored" for a credential with
                    no lease yet, or muted total — no "0 active" noise */}
                <div className="flex items-center gap-1 shrink-0 mr-5">
                  {svc.activeCount > 0 ? (
                    <span className={`text-body font-mono tabular-nums px-1.5 py-0.5 rounded-full ${
                      svc.hasExpiringSoon
                        ? "bg-amber-400/15 text-amber-400"
                        : "bg-teal-400/15 text-teal-400"
                    }`}>
                      {svc.activeCount} active
                    </span>
                  ) : svc.totalCount === 0 && svc.hasCredential ? (
                    <span
                      className="text-body px-1.5 py-0.5 rounded-full bg-muted text-fg-secondary"
                      title="A credential is stored for this service but no lease has been issued yet"
                    >
                      stored
                    </span>
                  ) : (
                    <span className="text-body tabular-nums text-fg-tertiary">
                      {svc.totalCount} total
                    </span>
                  )}
                </div>

                {/* Issue "+" button — always slightly visible, full on hover/focus */}
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation()
                    onIssue(svc.name)
                  }}
                  className="absolute right-3 opacity-25 group-hover:opacity-100 focus:opacity-100 transition-opacity w-5 h-5 flex items-center justify-center rounded bg-muted/80 hover:bg-teal-400/20 hover:text-teal-400 focus:bg-teal-400/20 focus:text-teal-400 text-muted-foreground"
                  aria-label={`Issue lease for ${svc.name}`}
                  title={`Issue lease for ${svc.name}`}
                >
                  <svg width="10" height="10" viewBox="0 0 10 10" fill="none" aria-hidden="true">
                    <line x1="5" y1="1" x2="5" y2="9" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                    <line x1="1" y1="5" x2="9" y2="5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                  </svg>
                </button>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
