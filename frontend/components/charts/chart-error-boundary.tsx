"use client"
import { Component, type ReactNode, type ErrorInfo } from "react"

interface Props { children: ReactNode }
interface State { hasError: boolean }

/**
 * Narrow error boundary for Recharts components. Recharts can occasionally
 * throw during rendering (ResizeObserver, SVG math on zero-size containers).
 * Without this, a chart crash escalates to the full dashboard error.tsx page.
 * Logs only the message — not the full Error — to avoid header/stack leakage.
 */
export class ChartErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false }

  static getDerivedStateFromError(): State {
    return { hasError: true }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[chart] render error:", error.message, info.componentStack?.slice(0, 200))
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex items-center justify-center h-48 text-sm text-muted-foreground">
          Chart unavailable
        </div>
      )
    }
    return this.props.children
  }
}
