"use client"

/**
 * R95-10 — built-in Cedar policy guide.
 *
 * Replaces the external GitHub link (wrong repo, and unreachable on
 * air-gapped on-prem installs) with a short offline guide covering the
 * rules operators trip over: exact action IDs, default-deny, forbid wins,
 * and `like` (only `*` — no regex).
 */

import { useState } from "react"
import { BookOpen } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="space-y-1.5">
      <h3 className="text-sm font-semibold text-foreground">{title}</h3>
      <div className="space-y-1.5 text-body text-muted-foreground">{children}</div>
    </section>
  )
}

function Code({ children }: { children: React.ReactNode }) {
  return (
    <pre className="overflow-x-auto rounded-sm border border-border bg-muted/40 px-2.5 py-1.5 font-mono text-xs text-foreground">
      {children}
    </pre>
  )
}

export function PolicyGuideContent() {
  return (
    <div className="space-y-4" data-testid="policy-guide-content">
      <Section title="1. Default deny">
        <p>
          Nothing is allowed unless a <code>permit</code> rule matches. An agent with no policy, or an action no
          rule mentions, is denied.
        </p>
      </Section>
      <Section title="2. Forbid always wins">
        <p>
          If any <code>forbid</code> matches, the request is denied — regardless of how many permits match or the
          order the rules are written in.
        </p>
        <Code>{`permit(principal, action == Agentum::Action::"tool:bash:ls", resource);
forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);`}</Code>
      </Section>
      <Section title="3. Use exact action IDs">
        <p>
          Actions are matched by exact ID, e.g. <code>Agentum::Action::&quot;tool:bash:kubectl:get&quot;</code> or{" "}
          <code>Agentum::Action::&quot;http.get&quot;</code>. A typo or a different casing matches nothing. Use{" "}
          <code>action in [ … ]</code> to list several.
        </p>
      </Section>
      <Section title="4. like supports only *">
        <p>
          <code>like</code> is a glob, not a regex. <code>*</code> matches any run of characters and{" "}
          <code>\*</code> is a literal star. Regex syntax such as <code>( ) [ ] + ? ^ $ |</code> is matched
          literally — so the rule silently matches nothing.
        </p>
        <Code>{`when { context.path like "/repos/*/pulls" }      // ok
when { context.path like "/repos/(.*)/[a-z]+$" }  // matches nothing`}</Code>
      </Section>
      <Section title="5. Check context before reading it">
        <p>
          Guard optional attributes with <code>has</code>:{" "}
          <code>context has user &amp;&amp; context.user.email like &quot;*@example.com&quot;</code>.
        </p>
      </Section>
      <Section title="6. Test what is saved">
        <p>
          The Simulator (and &quot;Test a command&quot; on the Shell commands tab) tests the <strong>saved</strong>{" "}
          policy only. To test a change, save it first — it becomes a draft revision that is applied once
          approved.
        </p>
      </Section>
    </div>
  )
}

/** The guide as a controlled dialog (opened from the page's ⋯ menu). */
export function PolicyGuideDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[640px] max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Cedar policy guide</DialogTitle>
          <DialogDescription>The essentials for writing policies that do what you expect.</DialogDescription>
        </DialogHeader>
        <PolicyGuideContent />
      </DialogContent>
    </Dialog>
  )
}

export function PolicyGuideButton() {
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        onClick={() => setOpen(true)}
        data-testid="policy-guide-button"
      >
        <BookOpen className="h-3.5 w-3.5 mr-1.5" /> Policy guide
      </Button>
      <PolicyGuideDialog open={open} onOpenChange={setOpen} />
    </>
  )
}
