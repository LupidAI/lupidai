"use client"

import { useEffect, useRef, useCallback, useMemo } from "react"
import createGlobe from "cobe"
import { fmtCompact } from "@/lib/format"

// ─── GlobeLive ───────────────────────────────────────────────────────────────
//
// Adapted from the cobe/globe-live reference.  Operator-grade theming
// (Lupid Copper-Forge palette) + per-marker floating "LIVE" pill chips
// anchored to canvas-rendered dot positions via the CSS Anchor Positioning
// API.  Pills fade out when their marker rotates to the back hemisphere
// using the `--cobe-visible-{id}` CSS variable cobe emits.
//
// Browser support: CSS Anchor Positioning is Chromium-125+ today.  We
// detect with `CSS.supports("position-anchor")` and skip pill rendering
// where unsupported — dots still render normally.

export interface GlobeMarker {
  /** Stable identifier — used to dedupe and key DOM annotations.  Cobe
   *  emits `--cobe-{id}` and `--cobe-visible-{id}` CSS variables when
   *  this is set, which the floating pills bind to. */
  id: string
  /** [latitude, longitude] in degrees. */
  location: [number, number]
  /** Region label rendered in the floating pill (e.g., "Bangalore"). */
  label?: string
  /** Aggregate hit count for this marker — rendered in the pill. */
  count?: number
}

export interface GlobeLiveProps {
  markers?: GlobeMarker[]
  className?: string
  /** Auto-rotation speed (radians per frame).  0 to freeze. */
  speed?: number
  /** Force the globe theme.  When unset, follows `prefers-color-scheme`. */
  theme?: "dark" | "light"
}

const DEFAULT_MARKERS: GlobeMarker[] = []

// Uniform dot size — small, clean, unambiguous.  The pill carries the
// hit-count semantics; the dot just marks the location.  Compare to the
// previous size-by-log10(hits) which produced 0.04–0.12 blobs.
const DOT_SIZE = 0.025

export function GlobeLive({
  markers = DEFAULT_MARKERS,
  className = "",
  speed = 0.0025,
  theme = "dark",
}: GlobeLiveProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const pointerInteracting = useRef<{ x: number; y: number } | null>(null)
  const dragOffset = useRef({ phi: 0, theta: 0 })
  const phiOffsetRef = useRef(0)
  const thetaOffsetRef = useRef(0)
  const isPausedRef = useRef(false)

  // CSS Anchor Positioning is required for the pill chips.  When absent,
  // the dots still render but the labels don't — the page degrades to the
  // pre-pill experience.
  const anchorSupported = useMemo(() => {
    if (typeof window === "undefined" || typeof CSS === "undefined") return false
    try {
      return CSS.supports("position-anchor", "--x")
    } catch {
      return false
    }
  }, [])

  const handlePointerDown = useCallback((e: React.PointerEvent) => {
    pointerInteracting.current = { x: e.clientX, y: e.clientY }
    if (canvasRef.current) canvasRef.current.style.cursor = "grabbing"
    isPausedRef.current = true
  }, [])

  const handlePointerUp = useCallback(() => {
    if (pointerInteracting.current !== null) {
      phiOffsetRef.current += dragOffset.current.phi
      thetaOffsetRef.current += dragOffset.current.theta
      dragOffset.current = { phi: 0, theta: 0 }
    }
    pointerInteracting.current = null
    if (canvasRef.current) canvasRef.current.style.cursor = "grab"
    isPausedRef.current = false
  }, [])

  useEffect(() => {
    const handlePointerMove = (e: PointerEvent) => {
      if (pointerInteracting.current !== null) {
        dragOffset.current = {
          phi: (e.clientX - pointerInteracting.current.x) / 300,
          theta: (e.clientY - pointerInteracting.current.y) / 1000,
        }
      }
    }
    window.addEventListener("pointermove", handlePointerMove, { passive: true })
    window.addEventListener("pointerup", handlePointerUp, { passive: true })
    return () => {
      window.removeEventListener("pointermove", handlePointerMove)
      window.removeEventListener("pointerup", handlePointerUp)
    }
  }, [handlePointerUp])

  useEffect(() => {
    if (!canvasRef.current) return
    const canvas = canvasRef.current
    let globe: ReturnType<typeof createGlobe> | null = null
    let animationId: number
    let phi = 0

    function init() {
      const width = canvas.offsetWidth
      if (width === 0 || globe) return

      const isDark = theme === "dark"
      globe = createGlobe(canvas, {
        devicePixelRatio: Math.min(window.devicePixelRatio || 1, 2),
        width,
        height: width,
        phi: 0,
        theta: 0.25,
        dark: isDark ? 1 : 0,
        diffuse: isDark ? 1.2 : 1.5,
        mapSamples: 16000,
        mapBrightness: isDark ? 4 : 8,
        baseColor: isDark ? [0.18, 0.18, 0.20] : [0.95, 0.95, 0.95],
        // Lupid copper-forge rose: #A83828 → [0.659, 0.220, 0.157]
        markerColor: [0.659, 0.220, 0.157],
        glowColor: isDark ? [0.29, 0.29, 0.31] : [0.94, 0.93, 0.91],
        markerElevation: 0.01,
        // Uniform dot size — count info goes in the pill, not the dot.
        markers: markers.map(m => ({
          location: m.location,
          size: DOT_SIZE,
          id: m.id,
        })),
        arcs: [],
        arcColor: [0.659, 0.220, 0.157],
        arcWidth: 0.5,
        arcHeight: 0.25,
        opacity: 0.85,
      })

      function animate() {
        if (!isPausedRef.current) phi += speed
        globe!.update({
          phi: phi + phiOffsetRef.current + dragOffset.current.phi,
          theta: 0.25 + thetaOffsetRef.current + dragOffset.current.theta,
        })
        animationId = requestAnimationFrame(animate)
      }
      animate()
      requestAnimationFrame(() => { if (canvas) canvas.style.opacity = "1" })
    }

    if (canvas.offsetWidth > 0) {
      init()
    } else {
      const ro = new ResizeObserver(entries => {
        if (entries[0]?.contentRect.width > 0) {
          ro.disconnect()
          init()
        }
      })
      ro.observe(canvas)
    }

    return () => {
      if (animationId) cancelAnimationFrame(animationId)
      if (globe) globe.destroy()
    }
  }, [markers, speed, theme])

  return (
    <div className={`relative aspect-square select-none ${className}`}>
      {/* Pulse keyframe scoped to this component instance. */}
      <style>{`
        @keyframes agentum-globe-live-pulse {
          0%, 100% { opacity: 1;    transform: scale(1);    }
          50%      { opacity: 0.55; transform: scale(0.78); }
        }
      `}</style>

      <canvas
        ref={canvasRef}
        onPointerDown={handlePointerDown}
        style={{
          width: "100%",
          height: "100%",
          cursor: "grab",
          opacity: 0,
          transition: "opacity 1.2s ease",
          touchAction: "none",
        }}
      />

      {/* Floating LIVE pills — anchored to dot screen positions through
          cobe's `--cobe-{id}` CSS anchor variables.  Hidden on browsers
          without CSS Anchor Positioning support (pre-Chromium 125). */}
      {anchorSupported && markers.map(m => (
        <div
          key={m.id}
          style={{
            position: "absolute",
            positionAnchor: `--cobe-${m.id}`,
            bottom: "anchor(top)",
            left: "anchor(center)",
            translate: "-50% 0",
            marginBottom: 10,
            display: "inline-flex",
            alignItems: "center",
            gap: "0.4rem",
            padding: "0.32rem 0.6rem",
            background: "linear-gradient(135deg, #181a1c 0%, #2a2d30 100%)",
            border: "1px solid rgba(255,255,255,0.08)",
            borderRadius: 6,
            boxShadow: "0 6px 16px rgba(0,0,0,0.32), 0 1px 0 rgba(255,255,255,0.05) inset",
            pointerEvents: "none" as const,
            whiteSpace: "nowrap" as const,
            opacity: `var(--cobe-visible-${m.id}, 0)`,
            filter: `blur(calc((1 - var(--cobe-visible-${m.id}, 0)) * 6px))`,
            transition: "opacity 0.35s ease, filter 0.35s ease",
            zIndex: 1,
          }}
        >
          {/* Pulsing dot */}
          <span
            aria-hidden
            style={{
              width: 7,
              height: 7,
              borderRadius: "50%",
              background: "#E04B36",
              boxShadow: "0 0 8px rgba(224,75,54,0.65), 0 0 2px rgba(224,75,54,0.9)",
              animation: "agentum-globe-live-pulse 1.45s ease-in-out infinite",
              flexShrink: 0,
            }}
          />
          {/* "LIVE" tag */}
          <span
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              fontSize: "0.6rem",
              fontWeight: 700,
              letterSpacing: "0.12em",
              color: "#FF6E59",
              textTransform: "uppercase" as const,
            }}
          >
            LIVE
          </span>
          {/* Region + count */}
          {(m.label || typeof m.count === "number") && (
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "0.35rem",
                fontFamily: "system-ui, -apple-system, sans-serif",
                fontSize: "0.62rem",
                color: "rgba(255,255,255,0.78)",
                paddingLeft: "0.45rem",
                borderLeft: "1px solid rgba(255,255,255,0.16)",
              }}
            >
              {m.label && <span>{m.label}</span>}
              {typeof m.count === "number" && (
                <>
                  {m.label && (
                    <span aria-hidden style={{ opacity: 0.45 }}>·</span>
                  )}
                  <span
                    style={{
                      fontVariantNumeric: "tabular-nums",
                      color: "rgba(255,255,255,0.94)",
                      fontWeight: 500,
                    }}
                    title={m.count.toLocaleString()}  // exact value on hover
                  >
                    {fmtCompact(m.count)}
                  </span>
                </>
              )}
            </span>
          )}
        </div>
      ))}
    </div>
  )
}
