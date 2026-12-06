"use client"

/**
 * Minimal workspace settings.
 *
 * Edits `name`, `description`, and `cascade_tenant_admins`. Slug is
 * immutable. Delete + restore are not yet implemented; for now the page
 * just exposes the basic editable surface.
 */

import { useEffect } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { z } from "zod"

import { api } from "@/lib/api"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { CascadeNote } from "@/components/cascade-note"
import { cn } from "@/lib/utils"

const schema = z.object({
  name: z.string().min(1).max(80),
  description: z.string().max(280).optional(),
  cascade_tenant_admins: z.boolean(),
})

type FormValues = z.infer<typeof schema>

export default function WorkspaceSettingsPage() {
  const { workspace } = useWorkspaceContext()
  const queryClient = useQueryClient()

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting, isDirty },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: {
      name: workspace.name,
      description: workspace.description ?? "",
      cascade_tenant_admins: workspace.cascade_tenant_admins,
    },
  })

  // Keep the form in sync if the workspace prop changes (e.g. after the
  // mutation invalidates and the parent layout refetches).
  useEffect(() => {
    reset({
      name: workspace.name,
      description: workspace.description ?? "",
      cascade_tenant_admins: workspace.cascade_tenant_admins,
    })
  }, [workspace.name, workspace.description, workspace.cascade_tenant_admins, reset])

  const saveMutation = useMutation({
    mutationFn: (values: FormValues) =>
      api.workspaces.update(workspace.workspace_id, {
        name: values.name,
        description: values.description?.trim() || undefined,
        cascade_tenant_admins: values.cascade_tenant_admins,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["workspaces", "list"] })
      queryClient.invalidateQueries({ queryKey: ["workspaces", "list", "switcher"] })
    },
  })

  const onSubmit = handleSubmit((values) => saveMutation.mutate(values))

  return (
    <section className="max-w-xl flex flex-col gap-6" data-testid="workspace-settings">
      <header className="flex flex-col gap-1">
        <h2 className="text-lg font-semibold tracking-tight text-foreground">
          Settings
        </h2>
        <p className="text-body text-muted-foreground">
          Edit the workspace name, description and cascade rule. Slug is
          immutable.
        </p>
      </header>

      {/* Uses the shared `<CascadeNote>` so this surface speaks the same
          visual language as the members pages. Toggle is below in the form;
          this banner just explains what the toggle currently does. */}
      <CascadeNote
        title={
          workspace.cascade_tenant_admins
            ? "Cascade is on"
            : "Cascade is off"
        }
        body={
          workspace.cascade_tenant_admins ? (
            <>
              Tenant Admins automatically receive WorkspaceAdmin on this
              workspace. Toggle below to opt out.
            </>
          ) : (
            <>
              Tenant Admins do not have access to this workspace unless
              granted directly. Toggle below to enable the cascade.
            </>
          )
        }
        tone={workspace.cascade_tenant_admins ? "info" : "warn"}
      />

      <form onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="ws-name" className="text-body font-medium text-foreground">
            Name
          </label>
          <input
            id="ws-name"
            type="text"
            {...register("name")}
            data-testid="workspace-settings-name"
            className={baseInputClass(!!errors.name)}
          />
          {errors.name && (
            <p className="text-meta text-destructive" role="alert">
              {errors.name.message}
            </p>
          )}
        </div>

        <div className="flex flex-col gap-1.5">
          <label htmlFor="ws-desc" className="text-body font-medium text-foreground">
            Description
          </label>
          <textarea
            id="ws-desc"
            rows={3}
            {...register("description")}
            data-testid="workspace-settings-description"
            className={cn(baseInputClass(!!errors.description), "resize-none")}
          />
          {errors.description && (
            <p className="text-meta text-destructive" role="alert">
              {errors.description.message}
            </p>
          )}
        </div>

        <label className="flex items-start gap-2 cursor-pointer">
          <input
            type="checkbox"
            {...register("cascade_tenant_admins")}
            data-testid="workspace-settings-cascade"
            className="mt-1 size-3.5 accent-primary cursor-pointer"
          />
          <span className="text-body text-muted-foreground">
            <span className="text-foreground">Cascade tenant admins.</span>
            <br />
            Tenant admins inherit Workspace Admin in this workspace.
          </span>
        </label>

        {saveMutation.isError && (
          <p className="text-body text-destructive" role="alert">
            {(saveMutation.error as Error)?.message ?? "Failed to save."}
          </p>
        )}
        {saveMutation.isSuccess && !isDirty && (
          <p className="text-body text-muted-foreground">Saved.</p>
        )}

        <div className="flex items-center justify-end">
          <button
            type="submit"
            disabled={!isDirty || isSubmitting || saveMutation.isPending}
            data-testid="workspace-settings-save"
            className="inline-flex h-8 items-center rounded-md bg-primary px-3 text-body font-medium text-primary-foreground hover:bg-primary/90 transition-colors disabled:opacity-60 disabled:cursor-not-allowed"
          >
            {saveMutation.isPending ? "Saving…" : "Save changes"}
          </button>
        </div>
      </form>
    </section>
  )
}

function baseInputClass(hasError: boolean): string {
  return cn(
    "h-8 w-full rounded-md border bg-background px-2.5 text-body text-foreground outline-none",
    "placeholder:text-fg-tertiary",
    "focus-visible:ring-2 focus-visible:ring-ring/40",
    hasError ? "border-destructive/60" : "border-border focus-visible:border-primary/40",
  )
}
