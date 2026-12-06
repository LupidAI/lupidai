import { redirect } from "next/navigation"

/**
 * `/tenant/platform` has no overview page of its own — the platform
 * plane is a hub for cross-tenant operator features split across
 * `tenants`, `identity-provider`, and `siem`. Visitors landing on the
 * bare URL would otherwise hit Next's 404 boundary; redirect to the
 * tenants sub-page as the platform-plane default.
 *
 * The parent `layout.tsx` already enforces SuperAdmin-only access, so
 * the redirect can be unconditional — non-SuperAdmins are bounced to
 * `/` from the layout effect before this page is hit.
 */
export default function PlatformIndexPage() {
  redirect("/tenant/platform/tenants")
}
