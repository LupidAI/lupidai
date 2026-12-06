"use client"

/**
 * ServiceSigil — deterministic 28×28 SVG geometric pattern from service name hash.
 * Each service gets a unique geometric shape from 12 variants.
 * Color family is determined by hash % 3: teal, amber, or violet.
 */

function serviceHash(name: string): number {
  let h = 0
  for (let i = 0; i < name.length; i++) {
    h = (h * 31 + name.charCodeAt(i)) >>> 0
  }
  return h % 12
}

const COLOR_FAMILIES = [
  "hsl(166, 60%, 45%)", // teal
  "hsl(38, 80%, 55%)",  // amber
  "hsl(258, 60%, 60%)", // violet
]

interface ServiceSigilProps {
  name: string
  size?: number
  className?: string
}

export function ServiceSigil({ name, size = 28, className }: ServiceSigilProps) {
  const hash = serviceHash(name)
  const colorFamily = COLOR_FAMILIES[hash % 3]

  const bgStyle = {
    fill: colorFamily,
    fillOpacity: 0.12,
  }
  const fgStyle = {
    fill: colorFamily,
    stroke: colorFamily,
    fillOpacity: 0.85,
    strokeOpacity: 0.85,
  }
  const strokeOnly = {
    fill: "none",
    stroke: colorFamily,
    strokeOpacity: 0.85,
  }

  function renderShape() {
    switch (hash) {
      case 0:
        // horizontal bars
        return (
          <>
            <rect x="4" y="7" width="20" height="2" rx="1" style={fgStyle} />
            <rect x="4" y="13" width="20" height="2" rx="1" style={fgStyle} />
            <rect x="4" y="19" width="20" height="2" rx="1" style={fgStyle} />
          </>
        )
      case 1:
        // circle with inner dot (api/spiral)
        return (
          <>
            <circle cx="14" cy="14" r="8" strokeWidth="2" style={strokeOnly} />
            <circle cx="14" cy="14" r="3" style={{ fill: colorFamily, fillOpacity: 0.85 }} />
          </>
        )
      case 2:
        // hexagon
        return (
          <polygon
            points="14,4 22,9 22,19 14,24 6,19 6,9"
            strokeWidth="1.5"
            style={{ ...strokeOnly, fill: colorFamily, fillOpacity: 0.2 }}
          />
        )
      case 3:
        // diamond
        return (
          <polygon
            points="14,4 22,14 14,24 6,14"
            strokeWidth="1.5"
            style={{ ...strokeOnly, fill: colorFamily, fillOpacity: 0.2 }}
          />
        )
      case 4:
        // cross/plus
        return (
          <>
            <rect x="12" y="4" width="4" height="20" rx="1" style={fgStyle} />
            <rect x="4" y="12" width="20" height="4" rx="1" style={fgStyle} />
          </>
        )
      case 5:
        // chevron right
        return (
          <polyline
            points="8,5 18,14 8,23"
            strokeWidth="2.5"
            style={{ fill: "none", stroke: colorFamily, strokeOpacity: 0.85 }}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )
      case 6:
        // shield
        return (
          <path
            d="M14 3 L22 7 L22 14 Q22 20 14 25 Q6 20 6 14 L6 7 Z"
            strokeWidth="1.5"
            style={{ ...strokeOnly, fill: colorFamily, fillOpacity: 0.15 }}
          />
        )
      case 7:
        // grid 2x2
        return (
          <>
            <rect x="4" y="4" width="8" height="8" rx="1" style={{ ...fgStyle, fillOpacity: 0.7 }} />
            <rect x="16" y="4" width="8" height="8" rx="1" style={{ ...fgStyle, fillOpacity: 0.4 }} />
            <rect x="4" y="16" width="8" height="8" rx="1" style={{ ...fgStyle, fillOpacity: 0.4 }} />
            <rect x="16" y="16" width="8" height="8" rx="1" style={{ ...fgStyle, fillOpacity: 0.7 }} />
          </>
        )
      case 8:
        // lightning bolt
        return (
          <polygon
            points="16,3 8,15 13,15 12,25 20,13 15,13"
            style={fgStyle}
          />
        )
      case 9:
        // key
        return (
          <>
            <circle cx="10" cy="12" r="5" strokeWidth="2" style={strokeOnly} />
            <line x1="15" y1="12" x2="24" y2="12" strokeWidth="2" style={{ stroke: colorFamily, strokeOpacity: 0.85 }} />
            <line x1="21" y1="12" x2="21" y2="16" strokeWidth="2" style={{ stroke: colorFamily, strokeOpacity: 0.85 }} />
            <line x1="18" y1="12" x2="18" y2="15" strokeWidth="2" style={{ stroke: colorFamily, strokeOpacity: 0.85 }} />
          </>
        )
      case 10:
        // triangle
        return (
          <polygon
            points="14,4 24,22 4,22"
            strokeWidth="1.5"
            style={{ ...strokeOnly, fill: colorFamily, fillOpacity: 0.15 }}
          />
        )
      case 11:
        // wave/sine
        return (
          <path
            d="M4 14 Q8 8 12 14 Q16 20 20 14 Q22 10 24 14"
            strokeWidth="2"
            style={{ fill: "none", stroke: colorFamily, strokeOpacity: 0.85 }}
            strokeLinecap="round"
          />
        )
      default:
        return null
    }
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 28 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      {/* Background rounded square */}
      <rect x="0" y="0" width="28" height="28" rx="6" style={bgStyle} />
      {renderShape()}
    </svg>
  )
}
