/**
 * Lucide icon resolver bounded to the catalog's whitelisted icon set.
 *
 * IMPORTANT: explicit per-icon imports (NOT `import * from "lucide-react"`).
 * Tree-shaking depends on the named-import form; star imports pull the
 * full library (~600 icons) into the bundle.
 *
 * Whitelist source of truth: the Rust catalog at
 * `crates/agentum-core/src/addons/catalog.rs` (the
 * `icon_names_are_lucide_canonical` compile-time test enforces every
 * `icon_name` in the catalog lives in this set). If the catalog adds a
 * new icon, both the Rust test and this map must be updated.
 */

import {
  Activity,
  Archive,
  BadgeCheck,
  Bell,
  Boxes,
  Clock,
  Cloud,
  Cpu,
  FileText,
  Key,
  LineChart,
  MessageSquare,
  Monitor,
  Plug,
  Puzzle,
  Server,
  Share2,
  Shield,
  UserCheck,
  Users,
  Webhook,
  type LucideIcon,
} from "lucide-react"

const ICONS: Record<string, LucideIcon> = {
  Activity,
  Archive,
  BadgeCheck,
  Bell,
  Boxes,
  Clock,
  Cloud,
  Cpu,
  FileText,
  Key,
  LineChart,
  MessageSquare,
  Monitor,
  Plug,
  Server,
  Share2,
  Shield,
  UserCheck,
  Users,
  Webhook,
}

export function IntegrationIcon({
  name,
  className,
}: {
  name: string
  className?: string
}) {
  const Component = ICONS[name] ?? Puzzle
  return (
    <Component
      className={className ?? "h-5 w-5 text-muted-foreground"}
      aria-hidden
    />
  )
}
