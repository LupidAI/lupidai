"use client"

/**
 * Three-step wizard for adding a push principal.
 *
 * Step 1 — Provider picker (4 cards: GitHub Actions, GitLab CI, Jenkins,
 *          Generic OIDC). Each card pre-fills the issuer URL.
 * Step 2 — Provider-specific form fields with a live preview of the
 *          resulting `oidc_sub_pattern`. The GHA / GitLab shortcuts build
 *          the pattern from operator-friendly inputs (repo, branch,
 *          environment, etc.); Jenkins routes to Generic OIDC; Generic
 *          OIDC is free-text issuer URL + sub pattern with a wildcard
 *          density check.
 * Step 3 — Confirm. Shows the full request shape and submits via the
 *          provided `onSubmit` handler. POST errors (e.g. 422 invalid
 *          pattern) are surfaced inline.
 *
 * The wizard is controlled by the parent — `open` / `onOpenChange` —
 * because the parent owns the TanStack Query mutation that invalidates
 * the list cache on success.
 */

import { useMemo, useState } from "react"
import { AlertCircle, ChevronLeft, ChevronRight } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { cn } from "@/lib/utils"

type ProviderId = "github_actions" | "gitlab_ci" | "jenkins" | "generic"

const GHA_ISSUER = "https://token.actions.githubusercontent.com"
const GITLAB_ISSUER_DEFAULT = "https://gitlab.com"

interface ProviderMeta {
  id: ProviderId
  label: string
  blurb: string
}

const PROVIDERS: ReadonlyArray<ProviderMeta> = [
  {
    id: "github_actions",
    label: "GitHub Actions",
    blurb: "OIDC tokens minted by Actions workflows.",
  },
  {
    id: "gitlab_ci",
    label: "GitLab CI",
    blurb: "OIDC tokens minted by GitLab pipelines.",
  },
  {
    id: "jenkins",
    label: "Jenkins",
    blurb: "Routed to Generic OIDC — sub claim format varies.",
  },
  {
    id: "generic",
    label: "Generic OIDC",
    blurb: "Free-text issuer URL + sub pattern.",
  },
]

type GhaRefType = "branch" | "tag" | "environment" | "pull_request"

interface GhaForm {
  repo: string
  refType: GhaRefType
  refName: string
}

type GitlabRefType = "branch" | "tag" | "mr"

interface GitlabForm {
  issuer: string
  projectPath: string
  refType: GitlabRefType
  refName: string
}

interface GenericForm {
  issuer: string
  subPattern: string
}

/** Build the GHA `oidc_sub_pattern` from operator-friendly inputs. */
export function buildGhaSubPattern(form: GhaForm): string {
  const { repo, refType, refName } = form
  if (!repo) return ""
  switch (refType) {
    case "branch":
      return `repo:${repo}:ref:refs/heads/${refName}`
    case "tag":
      return `repo:${repo}:ref:refs/tags/${refName}`
    case "environment":
      return `repo:${repo}:environment:${refName}`
    case "pull_request":
      return `repo:${repo}:pull_request`
  }
}

/** Build the GitLab `oidc_sub_pattern`. */
export function buildGitlabSubPattern(form: GitlabForm): string {
  if (!form.projectPath) return ""
  return `project_path:${form.projectPath}:ref_type:${form.refType}:ref:${form.refName}`
}

/** Returns the fraction (0–1) of `*` characters in the pattern. */
export function wildcardDensity(pattern: string): number {
  if (pattern.length === 0) return 0
  const stars = (pattern.match(/\*/g) ?? []).length
  return stars / pattern.length
}

interface AddWizardProps {
  open: boolean
  onOpenChange: (next: boolean) => void
  /** Submits the assembled request to the backend. Throws on failure. */
  onSubmit: (req: {
    oidc_iss: string
    oidc_sub_pattern: string
    description?: string
  }) => Promise<void>
}

export function AddWizard({ open, onOpenChange, onSubmit }: AddWizardProps) {
  const [step, setStep] = useState<1 | 2 | 3>(1)
  const [provider, setProvider] = useState<ProviderId | null>(null)
  const [gha, setGha] = useState<GhaForm>({
    repo: "",
    refType: "branch",
    refName: "main",
  })
  const [gitlab, setGitlab] = useState<GitlabForm>({
    issuer: GITLAB_ISSUER_DEFAULT,
    projectPath: "",
    refType: "branch",
    refName: "main",
  })
  const [generic, setGeneric] = useState<GenericForm>({
    issuer: "",
    subPattern: "",
  })
  const [description, setDescription] = useState("")
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const resolved = useMemo(() => {
    switch (provider) {
      case "github_actions":
        return {
          oidc_iss: GHA_ISSUER,
          oidc_sub_pattern: buildGhaSubPattern(gha),
        }
      case "gitlab_ci":
        return {
          oidc_iss: gitlab.issuer.trim(),
          oidc_sub_pattern: buildGitlabSubPattern(gitlab),
        }
      case "jenkins":
        // Jenkins flow is degraded → operator fills Generic OIDC fields.
        return {
          oidc_iss: generic.issuer.trim(),
          oidc_sub_pattern: generic.subPattern.trim(),
        }
      case "generic":
        return {
          oidc_iss: generic.issuer.trim(),
          oidc_sub_pattern: generic.subPattern.trim(),
        }
      default:
        return { oidc_iss: "", oidc_sub_pattern: "" }
    }
  }, [provider, gha, gitlab, generic])

  const wildcardWarn =
    resolved.oidc_sub_pattern.length > 0 &&
    wildcardDensity(resolved.oidc_sub_pattern) > 0.5

  function reset() {
    setStep(1)
    setProvider(null)
    setGha({ repo: "", refType: "branch", refName: "main" })
    setGitlab({
      issuer: GITLAB_ISSUER_DEFAULT,
      projectPath: "",
      refType: "branch",
      refName: "main",
    })
    setGeneric({ issuer: "", subPattern: "" })
    setDescription("")
    setSubmitError(null)
    setSubmitting(false)
  }

  function close(next: boolean) {
    if (!next) reset()
    onOpenChange(next)
  }

  async function handleSubmit() {
    setSubmitError(null)
    if (!resolved.oidc_iss || !resolved.oidc_sub_pattern) {
      setSubmitError("Issuer URL and sub pattern are required.")
      return
    }
    if (resolved.oidc_sub_pattern === "*") {
      setSubmitError("A bare `*` sub pattern is not permitted.")
      return
    }
    setSubmitting(true)
    try {
      await onSubmit({
        oidc_iss: resolved.oidc_iss,
        oidc_sub_pattern: resolved.oidc_sub_pattern,
        description: description.trim() || undefined,
      })
      reset()
      onOpenChange(false)
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Add failed")
      setSubmitting(false)
    }
  }

  const canAdvanceFromStep1 = provider != null
  const canAdvanceFromStep2 =
    resolved.oidc_iss.length > 0 && resolved.oidc_sub_pattern.length > 0

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        className="max-w-lg"
        data-testid="push-principal-add-wizard"
      >
        <DialogHeader>
          <DialogTitle>Add push principal</DialogTitle>
          <DialogDescription>
            Authorise an OIDC subject (CI runner, automation pipeline) to push
            manifest revisions for this agent. Step {step} of 3.
          </DialogDescription>
        </DialogHeader>

        {step === 1 && (
          <div
            className="grid grid-cols-1 gap-3 sm:grid-cols-2"
            data-testid="wizard-step-1"
          >
            {PROVIDERS.map((p) => {
              const active = provider === p.id
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setProvider(p.id)}
                  data-testid={`wizard-provider-${p.id}`}
                  data-active={active ? "true" : "false"}
                  className={cn(
                    "flex flex-col gap-1 rounded-md border border-border p-3 text-left transition-colors",
                    active
                      ? "bg-accent text-accent-foreground border-accent"
                      : "hover:bg-accent/50",
                  )}
                >
                  <span className="font-medium text-body">{p.label}</span>
                  <span className="text-meta text-muted-foreground">
                    {p.blurb}
                  </span>
                </button>
              )
            })}
          </div>
        )}

        {step === 2 && provider === "github_actions" && (
          <div className="flex flex-col gap-3" data-testid="wizard-step-2-gha">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gha-repo">Repository</Label>
              <Input
                id="gha-repo"
                value={gha.repo}
                onChange={(e) => setGha({ ...gha, repo: e.target.value })}
                placeholder="owner/repo"
                data-testid="wizard-gha-repo"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gha-ref-type">Ref type</Label>
              <Select
                value={gha.refType}
                onValueChange={(v) =>
                  setGha({ ...gha, refType: v as GhaRefType })
                }
              >
                <SelectTrigger id="gha-ref-type" data-testid="wizard-gha-ref-type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="branch">branch</SelectItem>
                  <SelectItem value="tag">tag</SelectItem>
                  <SelectItem value="environment">environment</SelectItem>
                  <SelectItem value="pull_request">pull_request</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {gha.refType !== "pull_request" && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="gha-ref-name">
                  {gha.refType === "environment" ? "Environment" : "Ref name"}
                </Label>
                <Input
                  id="gha-ref-name"
                  value={gha.refName}
                  onChange={(e) => setGha({ ...gha, refName: e.target.value })}
                  placeholder={
                    gha.refType === "tag"
                      ? "v*"
                      : gha.refType === "environment"
                        ? "production"
                        : "main"
                  }
                  data-testid="wizard-gha-ref-name"
                />
              </div>
            )}
          </div>
        )}

        {step === 2 && provider === "gitlab_ci" && (
          <div
            className="flex flex-col gap-3"
            data-testid="wizard-step-2-gitlab"
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gl-issuer">Issuer URL</Label>
              <Input
                id="gl-issuer"
                value={gitlab.issuer}
                onChange={(e) =>
                  setGitlab({ ...gitlab, issuer: e.target.value })
                }
                placeholder="https://gitlab.com"
                data-testid="wizard-gitlab-issuer"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gl-project">Project path</Label>
              <Input
                id="gl-project"
                value={gitlab.projectPath}
                onChange={(e) =>
                  setGitlab({ ...gitlab, projectPath: e.target.value })
                }
                placeholder="group/project"
                data-testid="wizard-gitlab-project"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gl-ref-type">Ref type</Label>
              <Select
                value={gitlab.refType}
                onValueChange={(v) =>
                  setGitlab({ ...gitlab, refType: v as GitlabRefType })
                }
              >
                <SelectTrigger id="gl-ref-type" data-testid="wizard-gitlab-ref-type">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="branch">branch</SelectItem>
                  <SelectItem value="tag">tag</SelectItem>
                  <SelectItem value="mr">mr</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gl-ref-name">Ref name</Label>
              <Input
                id="gl-ref-name"
                value={gitlab.refName}
                onChange={(e) =>
                  setGitlab({ ...gitlab, refName: e.target.value })
                }
                placeholder="main"
                data-testid="wizard-gitlab-ref-name"
              />
            </div>
          </div>
        )}

        {step === 2 && provider === "jenkins" && (
          <div
            className="flex flex-col gap-3"
            data-testid="wizard-step-2-jenkins"
          >
            <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-50/50 p-2 text-meta dark:bg-amber-950/20">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <p className="text-fg-secondary">
                We recommend Generic OIDC for Jenkins; your Jenkins OIDC
                plugin&apos;s <code className="font-mono">sub</code> claim
                format varies. Fill in your issuer URL and sub pattern below.
              </p>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="jk-issuer">Issuer URL (Jenkins)</Label>
              <Input
                id="jk-issuer"
                value={generic.issuer}
                onChange={(e) =>
                  setGeneric({ ...generic, issuer: e.target.value })
                }
                placeholder="https://jenkins.example.com"
                data-testid="wizard-jenkins-issuer"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="jk-sub">Sub pattern</Label>
              <Input
                id="jk-sub"
                value={generic.subPattern}
                onChange={(e) =>
                  setGeneric({ ...generic, subPattern: e.target.value })
                }
                placeholder="jenkins:pipeline:my-pipeline:branch:main"
                data-testid="wizard-jenkins-sub"
              />
            </div>
          </div>
        )}

        {step === 2 && provider === "generic" && (
          <div
            className="flex flex-col gap-3"
            data-testid="wizard-step-2-generic"
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gn-issuer">Issuer URL</Label>
              <Input
                id="gn-issuer"
                value={generic.issuer}
                onChange={(e) =>
                  setGeneric({ ...generic, issuer: e.target.value })
                }
                placeholder="https://oidc.example.com"
                data-testid="wizard-generic-issuer"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="gn-sub">Sub pattern</Label>
              <Input
                id="gn-sub"
                value={generic.subPattern}
                onChange={(e) =>
                  setGeneric({ ...generic, subPattern: e.target.value })
                }
                placeholder="my-system:context:identifier"
                data-testid="wizard-generic-sub"
              />
              <p className="text-meta text-muted-foreground">
                Supports <code className="font-mono">*</code> wildcards. The
                backend rejects bare <code className="font-mono">*</code> and
                very-low-specificity patterns.
              </p>
            </div>
          </div>
        )}

        {step === 2 && provider != null && (
          <div className="mt-2 flex flex-col gap-1.5">
            <Label htmlFor="description">Description (optional)</Label>
            <Textarea
              id="description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="What is this principal for?"
              rows={2}
              data-testid="wizard-description"
            />
          </div>
        )}

        {step === 2 && (
          <div
            className="mt-2 rounded-md border border-border bg-muted/30 p-3"
            data-testid="wizard-preview"
          >
            <div className="text-meta uppercase tracking-display-mono text-muted-foreground">
              Sub pattern preview
            </div>
            <div
              className="mt-1 font-mono text-body text-foreground break-all"
              data-testid="wizard-preview-pattern"
            >
              {resolved.oidc_sub_pattern || (
                <span className="text-muted-foreground">— (fill the form above)</span>
              )}
            </div>
            {wildcardWarn && (
              <div
                className="mt-2 flex items-start gap-1.5 text-meta text-amber-700 dark:text-amber-400"
                data-testid="wizard-wildcard-warn"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  This pattern is mostly wildcards — review for over-broad
                  matches before adding.
                </span>
              </div>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="flex flex-col gap-3" data-testid="wizard-step-3">
            <p className="text-body text-muted-foreground">
              Confirm the request below. The principal is created with the
              composite key{" "}
              <code className="font-mono">(agent_id, oidc_iss, oidc_sub_pattern)</code>.
            </p>
            <pre
              className="overflow-x-auto rounded-md border border-border bg-muted/30 p-3 text-meta font-mono"
              data-testid="wizard-confirm-payload"
            >
{JSON.stringify(
  {
    oidc_iss: resolved.oidc_iss,
    oidc_sub_pattern: resolved.oidc_sub_pattern,
    description: description.trim() || null,
  },
  null,
  2,
)}
            </pre>
            {submitError && (
              <div
                className="flex items-start gap-1.5 rounded-md border border-destructive/40 bg-destructive/5 p-2 text-meta text-destructive"
                data-testid="wizard-submit-error"
                role="alert"
              >
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{submitError}</span>
              </div>
            )}
          </div>
        )}

        <DialogFooter>
          {step > 1 && (
            <Button
              variant="outline"
              onClick={() => setStep((s) => (s === 3 ? 2 : 1))}
              disabled={submitting}
              data-testid="wizard-back"
            >
              <ChevronLeft className="mr-1 h-4 w-4" />
              Back
            </Button>
          )}
          {step < 3 && (
            <Button
              onClick={() => setStep((s) => (s === 1 ? 2 : 3))}
              disabled={
                (step === 1 && !canAdvanceFromStep1) ||
                (step === 2 && !canAdvanceFromStep2)
              }
              data-testid="wizard-next"
            >
              Next
              <ChevronRight className="ml-1 h-4 w-4" />
            </Button>
          )}
          {step === 3 && (
            <Button
              onClick={handleSubmit}
              disabled={submitting}
              data-testid="wizard-submit"
            >
              {submitting ? "Adding…" : "Add principal"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
