import type { NextConfig } from "next";
import path from "node:path";
import createNextIntlPlugin from "next-intl/plugin";

// ENT-7 (Wave 2.5) — next-intl scaffold. Locale is resolved per-request from a
// cookie / Accept-Language header (see i18n/request.ts); no `/[locale]/` route
// segment, so the App Router structure is untouched.
const withNextIntl = createNextIntlPlugin("./i18n/request.ts");

/**
 * Security headers applied to every response.
 * CSP is report-only in dev so it doesn't break hot reload.
 * Tighten in production by removing 'unsafe-inline' once CSS-in-JS is fully handled.
 */
const isDev = process.env.NODE_ENV !== "production";

// Backend API base for server-to-server rewrites.
// AGENTUM_API_INTERNAL_URL is evaluated at runtime (not baked in at build time like
// NEXT_PUBLIC_* vars), so it correctly picks up the Docker container hostname.
// Falls back to NEXT_PUBLIC_API_BASE for local dev, then to localhost default.
// Strip any accidental trailing /api/v1 suffix: the rewrite rules append it explicitly.
const apiBase = (
  process.env.AGENTUM_API_INTERNAL_URL ||
  process.env.NEXT_PUBLIC_API_BASE ||
  "http://localhost:7071"
)
  .replace(/\/api\/v1\/?$/, "")
  .replace(/\/$/, "");

const CSP = [
  "default-src 'self'",
  // Next.js inlines styles for fast initial paint; narrow further in production
  "style-src 'self' 'unsafe-inline'",
  // Next.js dev server uses eval for fast refresh
  isDev ? "script-src 'self' 'unsafe-eval' 'unsafe-inline'" : "script-src 'self' 'unsafe-inline'",
  // Allow the Rust API (same-origin via proxy rewrite, or via NEXT_PUBLIC_API_BASE)
  `connect-src 'self'${isDev ? ` ${apiBase}` : ""}`,
  "img-src 'self' data:",
  "font-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const securityHeaders = [
  // HSTS: tell browsers to always use HTTPS for this origin.
  // Only sent in production — dev runs over HTTP and the browser would cache
  // this directive, breaking subsequent local sessions if added in dev.
  ...(isDev ? [] : [
    { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  ]),
  // Prevent clickjacking
  { key: "X-Frame-Options", value: "DENY" },
  // Prevent MIME-type sniffing
  { key: "X-Content-Type-Options", value: "nosniff" },
  // Enable browser XSS protection (legacy browsers)
  { key: "X-XSS-Protection", value: "1; mode=block" },
  // Don't leak the referrer to third-party sites
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  // Restrict browser features
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  // Content Security Policy
  {
    key: isDev ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy",
    value: CSP,
  },
];

const nextConfig: NextConfig = {
  // Pin Turbopack workspace root to the frontend directory so module
  // resolution doesn't escape into the monorepo root (a stray
  // ../package-lock.json otherwise tricks Turbopack into picking it).
  turbopack: {
    root: path.resolve(__dirname),
  },

  // Suppress the floating Next.js dev toolbar/badge in the browser.
  devIndicators: false,

  // Standalone output: copies only the files needed to run into .next/standalone,
  // enabling a minimal Docker image without bundling all of node_modules.
  output: "standalone",

  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },

  async redirects() {
    // WS-30 — soft-land operators with stale bookmarks. permanent: false (307)
    // so the new path can still be reshaped in v1.1 without poisoning client
    // caches. `/shadow` and `/orphans` deliberately omitted — those operators
    // are tenant-admins who can navigate via the IA directly.
    //
    // UX overhaul W2-T7: `/agents` is no longer redirected here — it is a
    // real page (`app/(dashboard)/agents/page.tsx`) that forwards to the last
    // workspace's Agents inventory. Sources without a wildcard match the
    // exact path only, so `/agents/[id]` (the agent deep-link) and
    // `/agents/groups` below are unaffected — and likewise the project
    // `/fleets` index (→ Devices, UX-22) leaves `/fleets/[fleet_id]` alone.
    // That one is redirected here (a real 307 before any render, per the
    // Next redirecting guide) and again by a page-level `redirect()` in
    // `fleets/page.tsx`, which covers the route if this rule is ever dropped.
    return [
      { source: "/agents/groups",          destination: "/tenant/groups",            permanent: false },
      { source: "/settings/general/teams", destination: "/workspaces",               permanent: false },
      { source: "/settings/idp",           destination: "/tenant/platform/identity-provider", permanent: false },
      { source: "/settings/siem",          destination: "/tenant/platform/siem",     permanent: false },
      { source: "/settings/tenants",       destination: "/tenant/platform/tenants",  permanent: false },
      {
        source: "/workspaces/:ws/projects/:p/fleets",
        destination: "/workspaces/:ws/projects/:p/devices",
        permanent: false,
      },
      // TODO(WS-WEBHOOKS-WORKSPACE-MOVE): Q62 mandates workspace-scope, but
      // `/workspaces/[ws]/settings/webhooks` does not yet exist. The tenant
      // "Proposal webhooks" stub page only pointed elsewhere, so it was
      // deleted (W2-T7); both legacy URLs land on the tenant settings index
      // until the workspace surface lands.
      { source: "/settings/webhooks",        destination: "/tenant/settings", permanent: false },
      { source: "/tenant/settings/webhooks", destination: "/tenant/settings", permanent: false },
    ];
  },

  async rewrites() {
    return [
      // Health and metrics live at root level on the Rust backend (not under /api/v1) so they
      // bypass the API-key middleware. Map /api/v1/health* → /health* before the catch-all.
      { source: "/api/v1/health", destination: `${apiBase}/health` },
      { source: "/api/v1/health/:path*", destination: `${apiBase}/health/:path*` },
      // Proxy versioned API to Rust backend
      { source: "/api/v1/:path*", destination: `${apiBase}/api/v1/:path*` },
      // Proxy unversioned API paths — but NOT /api/auth/* (NextAuth + custom auth routes),
      // NOT /api/operator-mgmt/* (operator management — Next.js Route Handlers), and
      // NOT /api/webhooks/* (Next.js webhook handlers — no session required).
      {
        source: "/api/:path((?!auth/|operator-mgmt/|webhooks/).*)",
        destination: `${apiBase}/api/:path*`,
      },
    ];
  },
};

export default withNextIntl(nextConfig);
