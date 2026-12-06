// Browser-side IP → geo helper.  Deterministic by design — no network
// lookups, no MaxMind binary, no surprise 50MB blob in the bundle.
//
// Strategy:
//   1. Localhost / private CIDRs → Bangalore (12.9716, 77.5946).  This
//      matches the operator's expectation when running the SDK on a
//      laptop.
//   2. Public IP → seeded pseudo-random anchor on a known-populated
//      land cell, scattered ±2° so multiple IPs in the same region
//      don't land on top of each other.
//
// We do NOT pretend this is real geolocation.  The globe is for *fleet
// awareness*, not forensics; the audit log is where you go for actual
// source IPs.

export interface GeoPoint {
  lat: number
  lng: number
  /** Human-readable city/region — used by globe pill labels. */
  region: string
}

// Bangalore — stand-in for "I'm on a laptop".
const BANGALORE: GeoPoint = { lat: 12.9716, lng: 77.5946, region: "Bangalore" }

// Anchors chosen so dots fall on land near known infra hubs.
// Order matters only for fallback — the hash picks one by index.
const PUBLIC_ANCHORS: GeoPoint[] = [
  { lat: 37.7749, lng: -122.4194, region: "San Francisco" },
  { lat: 47.6062, lng: -122.3321, region: "Seattle" },
  { lat: 40.7128, lng: -74.0060,  region: "New York" },
  { lat: 38.9072, lng: -77.0369,  region: "Washington DC" },
  { lat: 41.8781, lng: -87.6298,  region: "Chicago" },
  { lat: 51.5074, lng: -0.1278,   region: "London" },
  { lat: 52.3676, lng: 4.9041,    region: "Amsterdam" },
  { lat: 50.1109, lng: 8.6821,    region: "Frankfurt" },
  { lat: 48.8566, lng: 2.3522,    region: "Paris" },
  { lat: 53.3498, lng: -6.2603,   region: "Dublin" },
  { lat: 35.6762, lng: 139.6503,  region: "Tokyo" },
  { lat: 1.3521,  lng: 103.8198,  region: "Singapore" },
  { lat: 22.3193, lng: 114.1694,  region: "Hong Kong" },
  { lat: -33.8688, lng: 151.2093, region: "Sydney" },
  { lat: -23.5505, lng: -46.6333, region: "São Paulo" },
  { lat: 19.0760, lng: 72.8777,   region: "Mumbai" },
]

/**
 * Returns true if the IP is local, loopback, link-local, or RFC1918.
 * Treats empty / missing strings as "local" so that an SDK that didn't
 * report a remote IP doesn't get scattered onto a random public anchor.
 */
export function isPrivateOrLocal(ip: string): boolean {
  if (!ip) return true
  const v = ip.trim().toLowerCase()
  if (v === "localhost") return true
  if (v === "127.0.0.1" || v === "0.0.0.0" || v === "::1" || v === "::") return true

  // RFC1918 IPv4
  if (/^10\./.test(v)) return true
  if (/^192\.168\./.test(v)) return true
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(v)) return true

  // Link-local 169.254.x.x and 100.64.x.x carrier-grade NAT
  if (/^169\.254\./.test(v)) return true
  if (/^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./.test(v)) return true

  // IPv6 unique-local fc00::/7 and link-local fe80::/10
  if (/^f[cd][0-9a-f]{2}:/.test(v)) return true
  if (/^fe[89ab][0-9a-f]:/.test(v)) return true

  return false
}

/**
 * Maps an IP string to a stable {lat, lng} for globe rendering.
 * Same IP → same coordinates across page reloads.
 */
export function ipToGeo(ip: string): GeoPoint {
  if (isPrivateOrLocal(ip)) return BANGALORE

  const seed = hashString(ip)
  const anchor = PUBLIC_ANCHORS[seed % PUBLIC_ANCHORS.length]

  // Scatter ±2° around the anchor so dense regions don't pile up.
  // Different bits of the seed feed lat vs lng so they're independent.
  const latJitter = ((seed >> 8) % 400) / 100 - 2  // [-2, +2]
  const lngJitter = ((seed >> 16) % 400) / 100 - 2

  return {
    lat: clampLat(anchor.lat + latJitter),
    lng: clampLng(anchor.lng + lngJitter),
    region: anchor.region,
  }
}

// FNV-1a 32-bit — small, fast, well-distributed for short strings.
function hashString(s: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = (h * 0x01000193) >>> 0
  }
  return h
}

function clampLat(lat: number): number {
  return Math.max(-85, Math.min(85, lat))
}

function clampLng(lng: number): number {
  if (lng > 180) return lng - 360
  if (lng < -180) return lng + 360
  return lng
}
