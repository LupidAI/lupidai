import Link from "next/link"
import { Eye, ArrowLeft, ShieldCheck, FileText, AlertTriangle } from "lucide-react"

export const metadata = {
  title: "Observe mode — Lupid",
  description:
    "What observe mode means, why a project enters it, and how to exit it by publishing a revision.",
}

export default function ObserveModeDocsPage() {
  return (
    <div className="mx-auto max-w-3xl px-6 py-12">
      <Link
        href="/"
        className="inline-flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground"
        data-testid="observe-mode-docs-back"
      >
        <ArrowLeft className="size-4" aria-hidden="true" />
        Back to dashboard
      </Link>

      <header className="mt-8 flex items-center gap-3">
        <Eye className="size-7 text-amber-600 dark:text-amber-400" aria-hidden="true" />
        <h1 className="text-3xl font-semibold tracking-tight">Observe mode</h1>
      </header>

      <p className="mt-4 text-base leading-relaxed text-muted-foreground">
        A project is in <strong className="font-medium text-foreground">observe mode</strong>{" "}
        when its active revision bundle is in state{" "}
        <code className="rounded bg-muted px-1.5 py-0.5 text-xs">policy_not_yet_declared</code>.
        Tool calls and prompts are <strong className="font-medium text-foreground">logged</strong>{" "}
        for audit and behavioral baselining, but the policy engine does{" "}
        <strong className="font-medium text-foreground">not block, redact, or require approvals</strong>.
        It is the safe default for a brand-new project that has not yet published its first revision.
      </p>

      <section className="mt-10 space-y-4">
        <h2 className="flex items-center gap-2 text-xl font-semibold">
          <FileText className="size-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
          What gets logged
        </h2>
        <ul className="list-inside list-disc space-y-1 text-sm text-muted-foreground">
          <li>Every LLM prompt and completion (provider, model, token counts)</li>
          <li>Every tool call (name, arguments, result)</li>
          <li>Every MCP server interaction</li>
          <li>DLP findings on prompts and tool results (advisory only)</li>
          <li>HITL signals (the agent never blocks on approval in observe mode)</li>
        </ul>
        <p className="text-sm text-muted-foreground">
          You can review these events on the project&apos;s{" "}
          <strong className="font-medium text-foreground">Audit</strong> tab. Filter by event type to
          see what your agent would be doing under enforcement.
        </p>
      </section>

      <section className="mt-10 space-y-4">
        <h2 className="flex items-center gap-2 text-xl font-semibold">
          <AlertTriangle className="size-5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          What does <em>not</em> happen
        </h2>
        <ul className="list-inside list-disc space-y-1 text-sm text-muted-foreground">
          <li>No tool call is blocked, regardless of policy declarations</li>
          <li>No prompt is rewritten or redacted</li>
          <li>No HITL approval is required before a tool runs</li>
          <li>No alert is fired on policy violations (alerts only fire under enforce mode)</li>
        </ul>
      </section>

      <section className="mt-10 space-y-4">
        <h2 className="flex items-center gap-2 text-xl font-semibold">
          <ShieldCheck className="size-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          How to exit observe mode
        </h2>
        <ol className="list-inside list-decimal space-y-2 text-sm text-muted-foreground">
          <li>
            Open the project&apos;s <strong className="font-medium text-foreground">Revisions</strong> tab.
          </li>
          <li>
            Draft a revision that declares the tools, MCP servers, and policy rules the agent should
            operate under.
          </li>
          <li>
            Simulate the revision against recent observed traffic to estimate the block / allow
            distribution before you commit.
          </li>
          <li>
            Approve the revision (multi-sig if your tenant requires it). On approval, the bundle
            transitions to <code className="rounded bg-muted px-1.5 py-0.5 text-xs">policy_active</code>{" "}
            and the banner clears.
          </li>
        </ol>
        <p className="text-sm text-muted-foreground">
          The banner stays visible across the project until a revision is published. Dismissing it
          only hides it for the current browser session — it returns on hard refresh by design, so
          observe mode is never silently forgotten.
        </p>
      </section>

      <section className="mt-10 space-y-3 rounded-md border border-border bg-muted/30 p-4">
        <h3 className="text-sm font-semibold">Why this default?</h3>
        <p className="text-sm text-muted-foreground">
          New projects ship without a policy because we don&apos;t want a strict default to silently
          break an agent on the first request. Observe mode lets you ship the integration, watch
          real traffic for a few hours or days, and then commit a policy that matches actual usage —
          rather than guessing in advance and tuning by trial and error.
        </p>
      </section>
    </div>
  )
}
