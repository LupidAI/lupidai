import { redirect } from "next/navigation"

import { auth } from "@/auth"
import { TenantShell } from "./tenant-shell"

/**
 * Tenant section layout.
 *
 * Mounts a persistent in-content tenant tab strip (`TenantShell` →
 * `DockableTopBar` + `TenantTabStrip`), mirroring the workspace/project
 * layouts. Previously tenant scope relied solely on the global LupiShell
 * flyout, which floats off-screen until hovered — so `/tenant/*` sub-pages
 * (Operators / Groups / Audit / Compliance / Billing / Flight-Recorder) had no
 * persistent nav, an asymmetry workspace/project pages don't have. The tab
 * strip restores parity; LupiShell stays as the global cross-scope rail.
 *
 * PASS2-FE-02 Item 11 (VERIFIED) — this layout only checks session presence
 * (no `minRole`) ON PURPOSE: the underlying Rust routes already enforce
 * per-endpoint roles server-side, and they differ by page:
 *   - `GET /tenant/operators` (`operators.rs:152 list_operators`) →
 *     `require_role(Admin)`.
 *   - `GET /tenant/compliance/governance-score`
 *     (`compliance.rs:1546 governance_score`) → `require_role(Viewer)`
 *     (compliance posture is intentionally broadly readable).
 * A single coarse `minRole` on the layout would be WRONG. The per-route
 * server-side gate is the source of truth; `TenantTabStrip` only hides tabs
 * per the same `minRole` vocabulary LupiShell uses, to avoid landing an
 * operator on a 403.
 */
export default async function TenantLayout({
  children,
}: {
  children: React.ReactNode
}) {
  const session = await auth()
  if (!session?.user) redirect("/login")

  return <TenantShell>{children}</TenantShell>
}
