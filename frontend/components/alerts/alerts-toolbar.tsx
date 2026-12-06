"use client"

/**
 * AlertsToolbar — the one filter bar for alert surfaces (UX overhaul §5,
 * W3-T5; adopted at workspace scope in W6-T7).
 *
 *   Window   [24 hours | 7 days | 30 days]
 *   Severity [All | Critical | High | Medium | Low | Info]
 *   Source   [All | Custom rules | Built-in]           (optional)
 *
 * Severity uses the one scale from `lib/status` (SEVERITY_LEVELS); each
 * option carries the intent dot so colour always pairs with a label.
 * Labels are sans, sentence case (Principle 2). The `scope` prop only
 * changes copy (a workspace toolbar says "across all projects").
 */

import * as React from "react"
import { X } from "lucide-react"

import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  INTENT_STYLES,
  SEVERITY_LEVELS,
  SEVERITY_STATUS,
  type SeverityLevel,
} from "@/lib/status"
import { cn } from "@/lib/utils"

export type AlertsScope = "workspace" | "project"

export type AlertsWindow = "24h" | "7d" | "30d"

export interface AlertsWindowSpec {
  key: AlertsWindow
  /** Sentence-case label for the pill. */
  label: string
  /** "last 24 hours" — for captions and section meta. */
  caption: string
  ms: number
}

export const ALERTS_WINDOWS: readonly AlertsWindowSpec[] = [
  { key: "24h", label: "24 hours", caption: "last 24 hours", ms: 24 * 3_600_000 },
  { key: "7d", label: "7 days", caption: "last 7 days", ms: 7 * 24 * 3_600_000 },
  { key: "30d", label: "30 days", caption: "last 30 days", ms: 30 * 24 * 3_600_000 },
]

export function alertsWindow(key: AlertsWindow): AlertsWindowSpec {
  return ALERTS_WINDOWS.find((w) => w.key === key) ?? ALERTS_WINDOWS[0]
}

export function isAlertsWindow(value: string | null | undefined): value is AlertsWindow {
  return value === "24h" || value === "7d" || value === "30d"
}

export type AlertsSeverityFilter = "all" | SeverityLevel

export function isAlertsSeverityFilter(value: string | null | undefined): value is AlertsSeverityFilter {
  return value === "all" || (SEVERITY_LEVELS as readonly string[]).includes(value ?? "")
}

/** Alert origin: a custom (tenant) rule or a built-in system rule. */
export type AlertsSourceFilter = "all" | "tenant_rule" | "system"

export function isAlertsSourceFilter(value: string | null | undefined): value is AlertsSourceFilter {
  return value === "all" || value === "tenant_rule" || value === "system"
}

export const ALERTS_SOURCE_OPTIONS: readonly { key: AlertsSourceFilter; label: string }[] = [
  { key: "all", label: "All" },
  { key: "tenant_rule", label: "Custom rules" },
  { key: "system", label: "Built-in" },
]

export interface AlertsToolbarProps {
  scope: AlertsScope
  window: AlertsWindow
  onWindowChange: (next: AlertsWindow) => void
  severity: AlertsSeverityFilter
  onSeverityChange: (next: AlertsSeverityFilter) => void
  /** Origin filter; omitted on surfaces that cannot filter by source. */
  source?: {
    value: AlertsSourceFilter
    onChange: (next: AlertsSourceFilter) => void
  }
  /** Extra controls (chips, dimension filters) rendered after the groups. */
  children?: React.ReactNode
  className?: string
  testId?: string
}

function Group({
  label,
  children,
  testId,
}: {
  label: string
  children: React.ReactNode
  testId?: string
}) {
  return (
    <div className="flex items-center gap-2" data-testid={testId}>
      <span className="font-sans text-meta text-fg-tertiary">{label}</span>
      {children}
    </div>
  )
}

const TRIGGER_CLASS =
  "h-6 flex-none gap-1.5 rounded-md px-2 font-sans text-meta font-medium normal-case tracking-normal"

export function AlertsToolbar({
  scope,
  window,
  onWindowChange,
  severity,
  onSeverityChange,
  source,
  children,
  className,
  testId = "alerts-toolbar",
}: AlertsToolbarProps) {
  const hasFilter = severity !== "all" || (source != null && source.value !== "all")
  return (
    <div
      data-testid={testId}
      data-scope={scope}
      role="group"
      aria-label={scope === "workspace" ? "Filter alerts across all projects" : "Filter alerts"}
      className={cn("flex flex-wrap items-center gap-x-5 gap-y-2", className)}
    >
      <Group label="Window" testId={`${testId}-window`}>
        <Tabs
          value={window}
          onValueChange={(v) => {
            if (isAlertsWindow(String(v))) onWindowChange(String(v) as AlertsWindow)
          }}
        >
          <TabsList aria-label="Time window" className="h-7 rounded-md">
            {ALERTS_WINDOWS.map((w) => (
              <TabsTrigger
                key={w.key}
                value={w.key}
                className={TRIGGER_CLASS}
                data-testid={`alerts-window-${w.key}`}
              >
                {w.label}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
      </Group>

      <Group label="Severity" testId={`${testId}-severity`}>
        <Tabs
          value={severity}
          onValueChange={(v) => {
            if (isAlertsSeverityFilter(String(v))) onSeverityChange(String(v) as AlertsSeverityFilter)
          }}
        >
          <TabsList aria-label="Severity" className="h-7 rounded-md">
            <TabsTrigger value="all" className={TRIGGER_CLASS} data-testid="severity-filter-all">
              All
            </TabsTrigger>
            {SEVERITY_LEVELS.map((level) => {
              const s = SEVERITY_STATUS[level]
              return (
                <TabsTrigger
                  key={level}
                  value={level}
                  className={TRIGGER_CLASS}
                  data-testid={`severity-filter-${level}`}
                >
                  <span
                    aria-hidden
                    className={cn("size-1.5 shrink-0 rounded-full", INTENT_STYLES[s.intent].dot)}
                  />
                  {s.label}
                </TabsTrigger>
              )
            })}
          </TabsList>
        </Tabs>
      </Group>

      {source && (
        <Group label="Source">
          <Tabs
            value={source.value}
            onValueChange={(v) => {
              if (isAlertsSourceFilter(String(v))) source.onChange(String(v) as AlertsSourceFilter)
            }}
          >
            <TabsList aria-label="Filter alerts by source" className="h-7 rounded-md" data-testid="alert-source-filter">
              {ALERTS_SOURCE_OPTIONS.map((o) => (
                <TabsTrigger
                  key={o.key}
                  value={o.key}
                  className={TRIGGER_CLASS}
                  data-testid={`alert-source-filter-${o.key}`}
                >
                  {o.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        </Group>
      )}

      {children}

      {hasFilter && (
        <button
          type="button"
          onClick={() => {
            onSeverityChange("all")
            source?.onChange("all")
          }}
          className="ml-auto inline-flex items-center gap-1 font-sans text-meta text-fg-secondary transition-colors hover:text-foreground"
          data-testid={`${testId}-clear`}
        >
          <X className="size-3" aria-hidden />
          Clear filters
        </button>
      )}
    </div>
  )
}
