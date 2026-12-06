"use client"

import { useMemo } from "react"
import dynamic from "next/dynamic"
import { useQuery } from "@tanstack/react-query"
import { useTheme } from "next-themes"
import { MapPin, Radio } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import type { InterceptionHealth } from "@/lib/types"
import { ipToGeo, isPrivateOrLocal } from "@/lib/ip-geo"
import { fmtRelative, fmtCompact } from "@/lib/format"
import type { GlobeMarker } from "@/components/globe-live"

// AgentReachPanel — the agent's "Locations" card: where its traffic came from
// in the last 24h (single-agent geolocation surface, ported from
// `origin/main:frontend/app/(dashboard)/agents/groups/page.tsx`). Owns its
// own InterceptionHealth query and its own SectionCard chrome (title
// "Locations"), so it drops into any tab or card slot as-is — don't wrap it
// in another card. UX overhaul W5-T2: "Reach" is not a UI term (§4 glossary).

const GlobeLive = dynamic(
  () => import("@/components/globe-live").then(m => m.GlobeLive),
  { ssr: false, loading: () => <GlobeSkeleton /> },
)

const REFRESH_MS = 15_000

// CSS anchor names (`--cobe-{id}`) only accept ident characters. Strip
// dots/colons from IPs. Lifted from `main:groups/page.tsx:67-69`.
function ipToCssId(ip: string): string {
  return ip.replace(/[^a-zA-Z0-9]/g, "")
}

interface AgentReachPanelProps {
  wsId: string
  pId: string
  agentId: string
}

const LOCATIONS_INFO = (
  <div className="space-y-2">
    <p>Where this agent&apos;s traffic came from in the last 24 hours, based on the last source IP seen.</p>
    <p>
      The map is illustrative: positions are derived from the IP address, not real
      geolocation. Exact source IPs are in Activity.
    </p>
  </div>
)

const LAST_24H = <span className="tabular-nums">Last 24 hours</span>

function LocationsCard({ testId, children }: { testId: string; children: React.ReactNode }) {
  return (
    <SectionCard
      testId={testId}
      title="Locations"
      icon={MapPin}
      meta={LAST_24H}
      info={LOCATIONS_INFO}
    >
      {children}
    </SectionCard>
  )
}

export function AgentReachPanel({ wsId, pId, agentId }: AgentReachPanelProps) {
  // Share TanStack cache with `InterceptionHealthPanel` (Overview tab)
  // so a hop from Overview → Reach is cache-warm. Both panels read the
  // same `api.agents.interceptionHealth` shape; aligning the
  // key avoids a redundant fetch on tab switch.
  const { data: health, isLoading, isError, error } = useQuery({
    queryKey: ["agent-interception-health", wsId, pId, agentId],
    queryFn: () => api.agents.interceptionHealth(wsId, pId, agentId),
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_MS / 2,
  })

  // Memo on `[ip, hit-count]` so a refetch that only updates `last_seen_at`
  // doesn't rebuild the marker (avoids globe re-init thrash).
  const marker = useMemo<GlobeMarker | null>(() => {
    const ip = (health?.last_seen_ip ?? "").trim()
    if (!ip) return null
    const geo = ipToGeo(ip)
    return {
      id: `ip-${ipToCssId(ip)}`,
      location: [geo.lat, geo.lng],
      label: geo.region,
      count: health?.request_count_24h ?? 0,
    }
  }, [health?.last_seen_ip, health?.request_count_24h])

  const markers = marker ? [marker] : []

  if (isLoading) return <ReachSkeleton />
  if (isError || !health) {
    const msg = error instanceof Error ? error.message : "unknown error"
    return <ReachErrorState message={msg} />
  }

  return (
    <LocationsCard testId="agent-reach-panel">
      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <ReachGlobeSection markers={markers} health={health} />
        <div className="space-y-4">
          <ReachKpiStrip health={health} marker={marker} />
          <ReachHotIpsRow health={health} marker={marker} />
          <ReachRegionsList marker={marker} />
        </div>
      </div>
    </LocationsCard>
  )
}

// ─── Section header + Globe ──────────────────────────────────────────────────

// Sub-headings inside the Locations card: sans, sentence case (the card's
// title is the only heading-weight text; principle 2 — no uppercase here).
function SectionHeader({ id, title }: { id: string; title: string }) {
  return (
    <h4 id={id} className="mb-2 text-meta font-medium text-fg-secondary">
      {title}
    </h4>
  )
}

function ReachGlobeSection({
  markers,
  health,
}: {
  markers: GlobeMarker[]
  health: InterceptionHealth
}) {
  const hasMarker = markers.length > 0
  const isLocalhost = hasMarker && isPrivateOrLocal(health.last_seen_ip)
  // Follow the app theme (a dark globe on a light card read as a black hole).
  const { resolvedTheme } = useTheme()
  const globeTheme = resolvedTheme === "light" ? "light" : "dark"

  return (
    <section aria-labelledby="reach-globe-heading" className="min-w-0">
      <SectionHeader id="reach-globe-heading" title="Map" />
      <div className="relative mx-auto w-full max-w-[560px]">
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 -z-10"
          style={{
            background:
              "radial-gradient(circle at 50% 50%, rgba(168,56,40,0.10) 0%, rgba(46,127,160,0.04) 30%, transparent 58%)",
          }}
        />
        {/* Light theme: cobe's light palette draws a near-white sphere, so
            when an ocean faces the viewer the globe reads as blank on the
            white card. A muted disc sits under the sphere's footprint (cobe
            draws it at 80% of the canvas, so inset 10%) and the canvas is
            multiplied over it: oceans take the disc tone, land dots stay
            dark, the canvas's transparent corners leave the card untouched.
            `isolate` keeps the blend inside this box. The LIVE pills are
            siblings of the canvas, so they are not blended. */}
        <div
          className={
            globeTheme === "light"
              ? "relative aspect-square isolate [&_canvas]:mix-blend-multiply"
              : "relative aspect-square"
          }
          data-testid="agent-reach-globe"
          data-globe-theme={globeTheme}
        >
          {globeTheme === "light" && (
            <div
              aria-hidden
              data-testid="agent-reach-globe-backdrop"
              className="pointer-events-none absolute inset-[10%] rounded-full bg-[radial-gradient(circle_at_35%_30%,var(--muted)_0%,color-mix(in_oklab,var(--muted-foreground)_18%,var(--muted))_100%)] ring-1 ring-border"
            />
          )}
          <GlobeLive markers={markers} theme={globeTheme} speed={0.0025} />
        </div>

        {!hasMarker && (
          <div
            className="absolute top-2 right-0 inline-flex items-center gap-2 text-meta text-foreground bg-background/80 border border-border backdrop-blur px-2.5 py-1.5 rounded-full"
            data-testid="agent-reach-cold-state"
          >
            <Radio aria-hidden className="size-3.5 text-fg-tertiary" />
            No traffic in the last 24 hours
          </div>
        )}

        {isLocalhost && (
          <div
            className="absolute bottom-2 left-0 inline-flex items-center gap-1.5 text-meta text-fg-secondary bg-background/80 border border-border backdrop-blur px-2 py-1 rounded-full"
            data-testid="agent-reach-localhost-banner"
          >
            <span aria-hidden className="size-1.5 rounded-full bg-status-info-fg" />
            Local address, shown at a placeholder location
          </div>
        )}
      </div>

      {/* Caption — the globe is an awareness visual, not forensic
          geolocation. Coordinates are deterministically derived from the
          source IP (see `lib/ip-geo.ts`); real source IPs live in Activity. */}
      <p
        className="mt-2 text-meta text-fg-tertiary text-center"
        data-testid="agent-reach-illustrative-caption"
      >
        Illustrative map, not real geolocation. Exact source IPs are in Activity.
      </p>
    </section>
  )
}

// ─── KPI strip ───────────────────────────────────────────────────────────────

function ReachKpiStrip({
  health,
  marker,
}: {
  health: InterceptionHealth
  marker: GlobeMarker | null
}) {
  // `InterceptionStatus` is "healthy" | "warning" | "stale" | "never_seen".
  // "Live" = healthy (recent successful interception); else idle.
  const isLive = health.status === "healthy"
  const ipCount = marker ? 1 : 0
  return (
    <section
      aria-labelledby="reach-kpi-heading"
      className="space-y-2"
      data-testid="agent-reach-kpi-strip"
    >
      <SectionHeader id="reach-kpi-heading" title="Traffic" />
      <div className="grid grid-cols-2 gap-2">
        <KpiTile label="Status">
          <StatusBadge
            intent={isLive ? "ok" : "neutral"}
            label={isLive ? "Live" : "Idle"}
            variant="dot"
            className="text-subhead font-semibold"
          />
        </KpiTile>
        <KpiTile label="Requests">
          <span
            className="text-subhead font-semibold tabular-nums"
            title={health.request_count_24h.toLocaleString()}
          >
            {fmtCompact(health.request_count_24h)}
          </span>
        </KpiTile>
        <KpiTile label="IP addresses">
          <span className="text-subhead font-semibold tabular-nums">{ipCount}</span>
        </KpiTile>
        <KpiTile label="Last seen">
          <span className="text-subhead font-semibold">{fmtRelative(health.last_seen_at)}</span>
        </KpiTile>
      </div>
    </section>
  )
}

function KpiTile({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border border-border bg-surface-2 px-3 py-2">
      <div className="mb-1 text-meta text-fg-secondary">{label}</div>
      <div className="leading-tight">{children}</div>
    </div>
  )
}

// ─── Hot IPs ─────────────────────────────────────────────────────────────────

function ReachHotIpsRow({
  health,
  marker,
}: {
  health: InterceptionHealth
  marker: GlobeMarker | null
}) {
  return (
    <section
      aria-labelledby="reach-hot-ips-heading"
      className="space-y-2"
      data-testid="agent-reach-hot-ips"
    >
      <SectionHeader id="reach-hot-ips-heading" title="Top IP addresses" />
      {!marker ? (
        <div className="rounded-md border border-border bg-surface-2 px-3 py-2 text-meta text-fg-secondary">
          No IP addresses seen yet.
        </div>
      ) : (
        <ul role="list" className="rounded-md border border-border bg-surface-2 divide-y divide-border">
          <li className="px-3 py-2">
            <div className="flex items-center justify-between gap-2 mb-1">
              <span className="inline-flex items-center gap-1.5 min-w-0">
                <span className="text-meta text-fg-tertiary tabular-nums w-3 shrink-0">1</span>
                <span className="text-meta font-mono text-foreground truncate">{health.last_seen_ip}</span>
                <span className="text-meta text-fg-secondary shrink-0">
                  · {marker.label ?? "—"}
                </span>
              </span>
              <span
                className="text-meta tabular-nums text-foreground shrink-0"
                title={health.request_count_24h.toLocaleString()}
              >
                {fmtCompact(health.request_count_24h)}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div className="h-[2px] flex-1 bg-border rounded-full overflow-hidden">
                <div className="h-full w-full bg-fg-tertiary" />
              </div>
              <span className="text-meta text-fg-tertiary truncate shrink-0 ml-2">
                {fmtRelative(health.last_seen_at)}
              </span>
            </div>
          </li>
        </ul>
      )}
    </section>
  )
}

// ─── Regions ─────────────────────────────────────────────────────────────────

function ReachRegionsList({ marker }: { marker: GlobeMarker | null }) {
  return (
    <section
      aria-labelledby="reach-regions-heading"
      className="space-y-2"
      data-testid="agent-reach-regions"
    >
      <SectionHeader id="reach-regions-heading" title="Regions" />
      {!marker ? (
        <div className="rounded-md border border-border bg-surface-2 px-3 py-2 text-meta text-fg-secondary">
          No regions seen yet.
        </div>
      ) : (
        <ul role="list" className="rounded-md border border-border bg-surface-2 divide-y divide-border">
          <li className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-meta text-foreground truncate">{marker.label ?? "—"}</span>
            <span className="text-meta text-fg-tertiary tabular-nums shrink-0">1 IP</span>
          </li>
        </ul>
      )}
    </section>
  )
}

// ─── Skeletons + error ───────────────────────────────────────────────────────

function GlobeSkeleton() {
  return (
    <div className="relative aspect-square">
      <div className="absolute inset-0 rounded-full bg-muted/10 animate-pulse" />
    </div>
  )
}

function ReachSkeleton() {
  return (
    <LocationsCard testId="agent-reach-locations-loading">
      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]" data-testid="agent-reach-skeleton">
        <div className="relative mx-auto w-full max-w-[560px]">
          <GlobeSkeleton />
        </div>
        <div className="space-y-4">
          <div className="h-24 rounded-md border border-border bg-muted/40 animate-pulse" />
          <div className="h-16 rounded-md border border-border bg-muted/40 animate-pulse" />
          <div className="h-10 rounded-md border border-border bg-muted/40 animate-pulse" />
        </div>
      </div>
    </LocationsCard>
  )
}

function ReachErrorState({ message }: { message: string }) {
  return (
    <LocationsCard testId="agent-reach-locations-error">
      <p className="text-body text-fg-secondary" data-testid="agent-reach-error">
        Couldn&apos;t load locations: {message}
      </p>
    </LocationsCard>
  )
}
