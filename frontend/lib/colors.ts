// Returns Tailwind className string for a given agent/session status
export function getStatusColor(status: string): string {
  switch (status?.toLowerCase()) {
    case "active":      return "text-emerald-500 bg-emerald-500/10 border-emerald-500/30"
    case "suspended":   return "text-amber-500 bg-amber-500/10 border-amber-500/30"
    case "quarantined": return "text-rose-500 bg-rose-500/10 border-rose-500/30"
    case "decommissioned": return "text-zinc-500 dark:text-zinc-400 bg-zinc-500/10 border-zinc-500/20"
    default:            return "text-muted-foreground bg-muted/50 border-border/50"
  }
}

// Returns Tailwind className string for alert severity
export function getSeverityColor(severity: string): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "text-rose-500 bg-rose-500/10 border-rose-500/30"
    case "high":     return "text-orange-500 bg-orange-500/10 border-orange-500/30"
    case "medium":   return "text-amber-500 bg-amber-500/10 border-amber-500/30"
    case "low":      return "text-sky-500 bg-sky-500/10 border-sky-500/30"
    case "info":     return "text-blue-400 bg-blue-500/10 border-blue-500/20"
    default:         return "text-muted-foreground bg-muted/50 border-border/50"
  }
}

// Returns left border color class for severity (used for card left borders)
export function getSeverityBorderColor(severity: string): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "border-l-rose-500"
    case "high":     return "border-l-orange-500"
    case "medium":   return "border-l-amber-500"
    case "low":      return "border-l-sky-500"
    default:         return "border-l-border"
  }
}

// Returns Tailwind className for trust level
export function getTrustColor(level: string): string {
  switch (level?.toLowerCase()) {
    case "high":   return "text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/30"
    case "medium": return "text-sky-600 dark:text-sky-400 bg-sky-500/10 border-sky-500/30"
    case "low":    return "text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/30"
    default:       return "text-muted-foreground bg-muted/50 border-border/50"
  }
}
