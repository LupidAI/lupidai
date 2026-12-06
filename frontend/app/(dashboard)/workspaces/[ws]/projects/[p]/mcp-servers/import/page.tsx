"use client"
/**
 * Bulk import for MCP servers.
 *
 * Accepts YAML / JSON / CSV and provisions a batch of MCP servers via
 * `POST /admin/bootstrap`. Bootstrap is agent-scoped, so the UI asks the
 * operator to pick one existing agent that the imported servers attach
 * to (with a grant for each). Re-running the same file is safe — backend
 * upserts by (tenant, name).
 *
 * Parsers are dynamically imported so they only land in the bundle when
 * an operator actually opens this page.
 */

import { useState, useMemo, useCallback, useRef } from "react"
import Link from "next/link"
import { useQuery, useMutation } from "@tanstack/react-query"
import { toast } from "sonner"
import { z } from "zod"
import {
  ArrowLeft, Upload, FileCode2, CheckCircle2, XCircle,
  AlertCircle, Loader2, Download,
} from "lucide-react"
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Chip } from "@/components/chip"
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from "@/components/ui/table"
import { Label } from "@/components/ui/label"
import { PermissionGate } from "@/components/permission-gate"
import { AgentChip } from "@/components/agent-chip"
import { api } from "@/lib/api"
import type { BootstrapMcpServer, BootstrapRequest } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"

// ─── Parsing ────────────────────────────────────────────────────────────────

type ParsedRow = {
  raw: Record<string, unknown>
  normalised: BootstrapMcpServer | null
  error: string | null
}

const mcpServerSchema = z.object({
  name: z.string().trim().min(1, "name is required"),
  url: z.string().trim().url("url must be a valid URL"),
  description: z.string().optional(),
  auth: z
    .object({
      type: z.string().trim().min(1),
      token: z.string().optional(),
      header_name: z.string().optional(),
    })
    .optional(),
  status: z.enum(["active", "disabled"]).optional(),
})

// Accepts camelCase (authType / headerName / apiKey) and snake_case wire shape.
// Normalises everything to BootstrapMcpServer.
function normaliseRow(raw: Record<string, unknown>): BootstrapMcpServer {
  const auth_type = (raw.auth_type ?? raw.authType) as string | undefined
  const header_name = (raw.auth_header_name ?? raw.authHeaderName ?? raw.header_name) as
    | string
    | undefined
  const token = (raw.api_key ?? raw.apiKey ?? raw.token) as string | undefined
  const nestedAuth = raw.auth as BootstrapMcpServer["auth"] | undefined

  const auth =
    nestedAuth ??
    (auth_type && auth_type !== "none"
      ? {
          type: auth_type,
          ...(token ? { token } : {}),
          ...(header_name ? { header_name } : {}),
        }
      : undefined)

  return {
    name: String(raw.name ?? "").trim(),
    url: String(raw.url ?? "").trim(),
    ...(raw.description ? { description: String(raw.description).trim() } : {}),
    ...(auth ? { auth } : {}),
    ...(raw.status ? { status: String(raw.status) } : {}),
  }
}

function validateRow(raw: Record<string, unknown>): ParsedRow {
  try {
    const normalised = normaliseRow(raw)
    const result = mcpServerSchema.safeParse(normalised)
    if (!result.success) {
      const msg = result.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")
      return { raw, normalised: null, error: msg }
    }
    return { raw, normalised: result.data as BootstrapMcpServer, error: null }
  } catch (e) {
    return { raw, normalised: null, error: (e as Error).message }
  }
}

type ParseResult =
  | { ok: true; rows: ParsedRow[] }
  | { ok: false; error: string }

// Parse file content based on extension. Parsers load on demand so the main
// dashboard bundle isn't bloated with YAML/CSV support.
async function parseFile(filename: string, text: string): Promise<ParseResult> {
  const lower = filename.toLowerCase()
  try {
    if (lower.endsWith(".json")) {
      const parsed = JSON.parse(text) as unknown
      return shapeRows(parsed)
    }
    if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
      const yaml = await import("js-yaml")
      const parsed = yaml.load(text) as unknown
      return shapeRows(parsed)
    }
    if (lower.endsWith(".csv")) {
      const Papa = (await import("papaparse")).default
      const result = Papa.parse<Record<string, unknown>>(text, {
        header: true,
        skipEmptyLines: true,
        transformHeader: (h: string) => h.trim(),
      })
      if (result.errors.length > 0) {
        return { ok: false, error: `CSV parse error: ${result.errors[0].message}` }
      }
      return shapeRows(result.data)
    }
    return { ok: false, error: `Unsupported file extension: ${filename}` }
  } catch (e) {
    return { ok: false, error: `Parse failed: ${(e as Error).message}` }
  }
}

// Accepts either `[{...}, {...}]` or `{ mcp_servers: [...] }` or `{ servers: [...] }`.
function shapeRows(parsed: unknown): ParseResult {
  let rows: unknown[] = []
  if (Array.isArray(parsed)) {
    rows = parsed
  } else if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>
    if (Array.isArray(obj.mcp_servers)) rows = obj.mcp_servers
    else if (Array.isArray(obj.mcpServers)) rows = obj.mcpServers
    else if (Array.isArray(obj.servers)) rows = obj.servers
  }
  if (rows.length === 0) {
    return {
      ok: false,
      error:
        "No rows found. Expected a top-level array, or an object with a `mcp_servers` / `servers` array.",
    }
  }
  const parsedRows: ParsedRow[] = rows.map((r) =>
    validateRow((r ?? {}) as Record<string, unknown>),
  )
  return { ok: true, rows: parsedRows }
}

// ─── Import runner ──────────────────────────────────────────────────────────

type RowStatus = "pending" | "running" | "success" | "failed"

interface RowState extends ParsedRow {
  status: RowStatus
  /** Populated after a successful bootstrap call. */
  result?: { created: boolean; server_id?: string }
  /** Populated after a failed row. */
  runtimeError?: string
}

const CHUNK_SIZE = 20

// Chunk the valid rows so each bootstrap call stays bounded. Invalid rows are
// skipped — they never leave the UI.
function chunk<T>(arr: T[], size: number): T[][] {
  const out: T[][] = []
  for (let i = 0; i < arr.length; i += size) {
    out.push(arr.slice(i, i + size))
  }
  return out
}

// ─── Page ───────────────────────────────────────────────────────────────────

function McpServersImportPageInner({ agentId }: { agentId: string }) {
  const { project } = useProjectContext()
  const [file, setFile] = useState<File | null>(null)
  const [parseError, setParseError] = useState<string | null>(null)
  const [rows, setRows] = useState<RowState[]>([])
  // Bulk-import bootstraps MCP servers for the project's single agent — the
  // target is fixed by project context (one project = one agent), not
  // operator-selectable.
  const targetAgentId = agentId
  const [running, setRunning] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  // Single-agent fetch (the project has exactly one); supplies the full
  // record the bootstrap payload needs (name/owner_email/purpose/framework).
  const { data: targetAgent } = useQuery({
    queryKey: ["project", project.project_id, "agent", agentId],
    queryFn: () => api.agents.get(project.workspace_id, project.project_id, agentId),
    enabled: !!agentId,
    staleTime: 5 * 60_000,
  })

  // File handling ---------------------------------------------------------
  const handleFile = useCallback(async (f: File) => {
    setFile(f)
    setParseError(null)
    setRows([])
    const text = await f.text()
    const result = await parseFile(f.name, text)
    if (!result.ok) {
      setParseError(result.error)
      return
    }
    setRows(
      result.rows.map((r) => ({
        ...r,
        status: "pending" as const,
      })),
    )
  }, [])

  // Drag + drop
  const onDrop = useCallback(
    (e: React.DragEvent<HTMLDivElement>) => {
      e.preventDefault()
      const f = e.dataTransfer.files[0]
      if (f) void handleFile(f)
    },
    [handleFile],
  )

  const validRows = useMemo(() => rows.filter((r) => !r.error), [rows])
  const invalidCount = rows.length - validRows.length

  const importMutation = useMutation({
    mutationFn: async () => {
      if (!targetAgent) throw new Error("Select an agent before importing")
      if (validRows.length === 0) throw new Error("No valid rows to import")

      setRunning(true)
      // Mark all valid rows as queued for visibility; running/failed flip per chunk.
      setRows((prev) =>
        prev.map((r) => (r.error ? r : { ...r, status: "pending" })),
      )

      let ok = 0
      let failed = 0
      const batches = chunk(validRows, CHUNK_SIZE)
      for (const batch of batches) {
        // Mark batch rows as running.
        const batchNames = new Set(batch.map((r) => r.normalised!.name))
        setRows((prev) =>
          prev.map((r) =>
            r.normalised && batchNames.has(r.normalised.name)
              ? { ...r, status: "running" }
              : r,
          ),
        )

        const body: BootstrapRequest = {
          agent: {
            name: targetAgent.name,
            owner_email: targetAgent.owner_email,
            purpose: targetAgent.purpose,
            framework: targetAgent.framework,
          },
          mcp_servers: batch.map((r) => r.normalised!),
          grants: batch.map((r) => ({
            mcp_server_name: r.normalised!.name,
            allowed_tools: ["*"],
          })),
        }

        try {
          const resp = await api.admin.bootstrap(body)
          // Index response by server name for fast lookup.
          const byName = new Map(
            resp.mcp_servers.map((s) => [s.name, s]),
          )
          setRows((prev) =>
            prev.map((r) => {
              if (!r.normalised) return r
              const match = byName.get(r.normalised.name)
              if (!match) return r
              return {
                ...r,
                status: "success" as const,
                result: { created: match.created, server_id: match.server_id },
              }
            }),
          )
          ok += batch.length
        } catch (e) {
          const msg = (e as Error).message
          setRows((prev) =>
            prev.map((r) =>
              r.normalised && batchNames.has(r.normalised.name)
                ? { ...r, status: "failed" as const, runtimeError: msg }
                : r,
            ),
          )
          failed += batch.length
          // Don't throw — keep going; surface per-row errors in the table.
        }
      }
      return { ok, failed }
    },
    onSuccess: ({ ok, failed }) => {
      setRunning(false)
      if (failed > 0) {
        toast.error(`${ok} imported, ${failed} failed`)
      } else {
        toast.success(`${ok} MCP server${ok === 1 ? "" : "s"} imported`)
      }
    },
    onError: (e: Error) => {
      setRunning(false)
      toast.error(e.message)
    },
  })

  const successCount = rows.filter((r) => r.status === "success").length
  const failCount = rows.filter((r) => r.status === "failed").length

  return (
    <PermissionGate
      minRole="admin"
      fallback={
        <div className="flex items-center justify-center py-24">
          <p className="text-sm text-muted-foreground">
            Bulk import requires Admin or higher.
          </p>
        </div>
      }
    >
      <div className="space-y-4">
        {/* ── Header ──────────────────────────────────────────────────── */}
        <div className="flex items-center gap-3 pb-4 border-b border-border/[0.08]">
          <Link
            href={`/workspaces/${project.workspace_id}/projects/${project.project_id}/mcp-servers`}
            className="size-7 flex items-center justify-center rounded-sm text-fg-tertiary hover:text-fg-secondary hover:bg-muted/[0.08] transition-colors shrink-0"
            aria-label="Back to MCP Servers"
          >
            <ArrowLeft className="size-3.5" />
          </Link>
          <div className="shrink-0 min-w-0">
            <h1 className="text-xl font-semibold tracking-tight leading-none">Bulk Import</h1>
            <p className="text-body text-fg-tertiary mt-0.5 tracking-wide">
              YAML / JSON / CSV — deduplicated by name
            </p>
          </div>
          <div className="flex-1" />
          <a
            href="/samples/mcp_servers.example.yaml"
            download
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-sm border border-border/70 text-body font-medium text-fg-secondary hover:text-foreground hover:bg-muted/[0.08] transition-colors"
          >
            <Download className="size-3.5" />
            Sample YAML
          </a>
        </div>

        {/* ── Step 1: Target agent ────────────────────────────────────── */}
        <section className="border border-border bg-card">
          <header className="px-4 py-2.5 border-b border-border">
            <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">1. target agent</div>
            <p className="text-meta text-fg-secondary mt-0.5">
              Imported servers are registered in this tenant and granted to this
              project&apos;s agent.
            </p>
          </header>
          <div className="px-4 py-3">
            <div className="max-w-md space-y-1.5">
              <Label className="text-xs">Agent</Label>
              <AgentChip
                agentId={targetAgentId}
                agentName={targetAgent?.name}
                className="sm:w-full"
              />
            </div>
          </div>
        </section>
        {/* ── Step 2: File picker / dropzone ──────────────────────────── */}
        <section className="border border-border bg-card">
          <header className="px-4 py-2.5 border-b border-border">
            <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">2. upload file</div>
            <p className="text-meta text-fg-secondary mt-0.5">
              YAML / YML / JSON / CSV. Rows must include <code className="text-foreground">name</code> and{" "}
              <code className="text-foreground">url</code>; everything else is optional.
            </p>
          </header>
          <div className="px-4 py-3">
            <div
              onDrop={onDrop}
              onDragOver={(e) => e.preventDefault()}
              className="border-2 border-dashed border-border rounded-lg p-6 text-center hover:border-border/80 transition-colors"
            >
              <Upload className="h-8 w-8 text-muted-foreground mx-auto mb-2" />
              <p className="text-sm mb-2">
                {file ? (
                  <span className="font-mono text-foreground">{file.name}</span>
                ) : (
                  "Drop a file here or click to browse"
                )}
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".yaml,.yml,.json,.csv"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) void handleFile(f)
                }}
              />
              <Button
                size="sm"
                variant="outline"
                onClick={() => fileInputRef.current?.click()}
              >
                Browse files…
              </Button>
            </div>

            {parseError && (
              <div className="mt-3 flex items-start gap-2 px-3 py-2 rounded-md bg-rose-500/[0.08] border border-rose-500/[0.25] text-rose-400">
                <AlertCircle className="size-3.5 shrink-0 mt-0.5" />
                <span className="text-body">{parseError}</span>
              </div>
            )}
          </div>
        </section>
        {/* ── Step 3: Preview + import ────────────────────────────────── */}
        {rows.length > 0 && (
          <section className="border border-border bg-card">
            <header className="px-4 py-2.5 border-b border-border">
              <div className="flex items-center justify-between gap-4 flex-wrap">
                <div>
                  <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
                    3. preview ({rows.length} row{rows.length === 1 ? "" : "s"})
                  </div>
                  <p className="text-meta text-fg-secondary mt-0.5">
                    {validRows.length} valid · {invalidCount} invalid · batched into chunks of {CHUNK_SIZE}
                  </p>
                </div>
                <Button
                  size="sm"
                  onClick={() => importMutation.mutate()}
                  disabled={
                    !targetAgentId || validRows.length === 0 || running || importMutation.isPending
                  }
                  className="gap-1.5"
                >
                  {running || importMutation.isPending ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Upload className="h-3.5 w-3.5" />
                  )}
                  Import {validRows.length} row{validRows.length === 1 ? "" : "s"}
                </Button>
              </div>
              {(successCount > 0 || failCount > 0) && (
                <div className="flex gap-2 mt-2">
                  {successCount > 0 && (
                    <Badge
                      variant="outline"
                      className="text-body text-emerald-500 border-emerald-500/30 bg-emerald-500/[0.08]"
                    >
                      {successCount} imported
                    </Badge>
                  )}
                  {failCount > 0 && (
                    <Badge
                      variant="outline"
                      className="text-body text-rose-500 border-rose-500/30 bg-rose-500/[0.08]"
                    >
                      {failCount} failed
                    </Badge>
                  )}
                </div>
              )}
            </header>
            <div className="px-4 py-3">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8" />
                    <TableHead className="text-xs">Name</TableHead>
                    <TableHead className="text-xs">URL</TableHead>
                    <TableHead className="text-xs">Auth</TableHead>
                    <TableHead className="text-xs text-right">Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((r, i) => {
                    const name = r.normalised?.name ?? String(r.raw.name ?? "(unnamed)")
                    const url = r.normalised?.url ?? String(r.raw.url ?? "")
                    const auth = r.normalised?.auth?.type ?? "none"
                    return (
                      <TableRow key={`${name}-${i}`}>
                        <TableCell>
                          {r.error ? (
                            <XCircle className="h-3.5 w-3.5 text-rose-500" />
                          ) : r.status === "success" ? (
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                          ) : r.status === "failed" ? (
                            <XCircle className="h-3.5 w-3.5 text-rose-500" />
                          ) : r.status === "running" ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />
                          ) : (
                            <FileCode2 className="h-3.5 w-3.5 text-fg-tertiary" />
                          )}
                        </TableCell>
                        <TableCell className="text-xs font-medium">{name}</TableCell>
                        <TableCell className="text-xs font-mono text-muted-foreground truncate max-w-[240px]">
                          {url}
                        </TableCell>
                        <TableCell>
                          <Chip tone="muted">
                            {auth}
                          </Chip>
                        </TableCell>
                        <TableCell className="text-right">
                          {r.error ? (
                            <span className="text-body text-rose-500">{r.error}</span>
                          ) : r.runtimeError ? (
                            <span className="text-body text-rose-500">{r.runtimeError}</span>
                          ) : r.status === "success" ? (
                            <span className="text-body text-emerald-500">
                              {r.result?.created ? "created" : "existed"}
                            </span>
                          ) : (
                            <span className="text-body text-muted-foreground capitalize">
                              {r.status}
                            </span>
                          )}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          </section>
        )}
      </div>
    </PermissionGate>
  )
}

export default function McpServersImportPage() {
  // The "agent not onboarded → /onboard" guard is gone — every project is
  // created with its agent atomically, so `agent_id` is always present;
  // `?? ""` is a dead-but-safe narrowing fallback.
  const { project } = useProjectContext()
  return <McpServersImportPageInner agentId={project.agent_id ?? ""} />
}
