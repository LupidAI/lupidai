"use client"

/**
 * Shared RJSF config form used by the IntegrationAddDrawer and
 * IntegrationOverrideDrawer.
 *
 * Extracted from the legacy `addon-config-sheet.tsx`; behavior
 * preserved verbatim:
 *   - Lazy-loaded via `next/dynamic({ ssr: false })` by the caller —
 *     RJSF + ajv8 are ~200 KB gzipped.
 *   - JSON-schema parsing is fenced in try/catch; malformed
 *     `config_schema` strings degrade to an empty form (no throw).
 *   - Secret-masking heuristic: top-level property names matching
 *     `/secret|token|password|webhook_url|api_key/i` get the RJSF
 *     `{ "ui:widget": "password" }` override. **Do NOT remove this
 *     regex** — without it, Slack webhook URLs + HMAC secrets render
 *     as plaintext (regression vs the legacy component).
 *
 * `data-testid`:
 *   - submit button: `integration-config-save-${addon.id}`
 */

import { useMemo, useState } from "react"
import Form from "@rjsf/core"
import validator from "@rjsf/validator-ajv8"
import type { IChangeEvent } from "@rjsf/core"

import { Button } from "@/components/ui/button"
import type { AddonCatalogEntry } from "@/lib/types"

export interface ConfigFormProps {
  addon: AddonCatalogEntry
  initialConfig: Record<string, unknown>
  onSave: (config: Record<string, unknown>) => void
  onCancel?: () => void
  /** Override the submit button label (e.g. "Save override"). */
  submitLabel?: string
}

export function ConfigForm({
  addon,
  initialConfig,
  onSave,
  onCancel,
  submitLabel,
}: ConfigFormProps) {
  const schema = useMemo<Record<string, unknown>>(() => {
    try {
      const parsed = JSON.parse(addon.config_schema ?? "{}") as unknown
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>
      }
      return {}
    } catch {
      // Malformed JSON — degrade to empty form per legacy behavior.
      return {}
    }
  }, [addon.config_schema])

  const uiSchema = useMemo(
    () => buildSecretMaskingUiSchema(schema),
    [schema],
  )

  const [formData, setFormData] =
    useState<Record<string, unknown>>(initialConfig)

  return (
    <Form
      schema={schema}
      uiSchema={uiSchema}
      formData={formData}
      validator={validator}
      onChange={(e: IChangeEvent) => {
        const next = (e.formData ?? {}) as Record<string, unknown>
        setFormData(next)
      }}
      onSubmit={() => onSave(formData)}
    >
      <div className="flex flex-row justify-end gap-2 pt-2">
        {onCancel && (
          <Button type="button" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
        )}
        <Button
          type="submit"
          data-testid={`integration-config-save-${addon.id}`}
        >
          {submitLabel ?? "Save"}
        </Button>
      </div>
    </Form>
  )
}

/**
 * Walk the JSON Schema's top-level `properties` map; for each key whose
 * name matches a known secret-ish pattern, attach `{ "ui:widget":
 * "password" }`. Returns an empty uiSchema when no properties match —
 * RJSF treats that as "use defaults", which is what we want.
 *
 * Pattern matches the legacy `addon-config-sheet.tsx` exactly. Adding
 * new tokens here is safe; removing them is a regression risk (Slack
 * webhook + HMAC secret would render plaintext).
 */
function buildSecretMaskingUiSchema(
  schema: Record<string, unknown>,
): Record<string, unknown> {
  const props = (schema as { properties?: Record<string, unknown> })
    .properties
  if (!props || typeof props !== "object") return {}

  const masked: Record<string, unknown> = {}
  for (const key of Object.keys(props)) {
    if (/secret|token|password|webhook_url|api_key/i.test(key)) {
      masked[key] = { "ui:widget": "password" }
    }
  }
  return masked
}
