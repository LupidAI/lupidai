"use client"
import { useState, useEffect, useCallback } from "react"
import { RefreshCw } from "lucide-react"
import { cn } from "@/lib/utils"

interface LastRefreshedProps {
  /** Epoch ms from React Query's `dataUpdatedAt` */
  dataUpdatedAt: number
  /** Called when user clicks the refresh button */
  onRefresh: () => void
  /** Whether a refetch is currently in flight */
  isRefetching?: boolean
  className?: string
}

function timeAgo(ms: number): string {
  const secs = Math.floor((Date.now() - ms) / 1000)
  if (secs < 5)  return "just now"
  if (secs < 60) return `${secs}s ago`
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m ago`
  return `${Math.floor(mins / 60)}h ago`
}

export function LastRefreshed({ dataUpdatedAt, onRefresh, isRefetching, className }: LastRefreshedProps) {
  const [label, setLabel] = useState(() => timeAgo(dataUpdatedAt))

  useEffect(() => {
    setLabel(timeAgo(dataUpdatedAt))
    const id = setInterval(() => setLabel(timeAgo(dataUpdatedAt)), 5_000)
    return () => clearInterval(id)
  }, [dataUpdatedAt])

  const handleRefresh = useCallback(() => {
    if (!isRefetching) onRefresh()
  }, [isRefetching, onRefresh])

  if (!dataUpdatedAt) return null

  return (
    <button
      onClick={handleRefresh}
      title="Refresh now"
      disabled={isRefetching}
      className={cn(
        "inline-flex items-center gap-1.5 text-body text-fg-tertiary hover:text-fg-secondary",
        "transition-colors duration-150 cursor-pointer disabled:cursor-not-allowed group",
        className
      )}
    >
      <RefreshCw className={cn(
        "h-3 w-3 transition-transform duration-500",
        isRefetching && "animate-spin"
      )} />
      <span className="tabular-nums">Updated {label}</span>
    </button>
  )
}
