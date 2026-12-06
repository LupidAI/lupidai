/**
 * S5-B — module-identity-proof MCP execution governance entrypoints.
 *
 * Why this module exists
 * ----------------------
 * The stdio/HTTP MCP monkey-patches (`instrumentation/mcp-stdio-patch.ts`,
 * `instrumentation/mcp-http.ts`) only govern MCP tool calls that route through
 * the copy of `@modelcontextprotocol/sdk` the SDK patched. A host application
 * that resolves its OWN copy (e.g. LobeChat's `file:`-linked monorepo) escapes
 * the prototype patch entirely. These two functions are a plain callable API
 * the host calls at its tool-execution chokepoint — NO monkey-patch, no module
 * identity assumptions. This is additive: the interceptors keep covering the
 * cases where they DO apply; `governMcpToolCall` is the reliable host-callable
 * path for the cases they cannot reach.
 *
 * `governMcpToolCall` = evaluate (existing PDP-first→central fail-CLOSED
 * evaluator) → audit (existing `emitMcpAudit`) → fire-and-forget session
 * report (`event: "call"`). It NEVER executes the tool — the host does that
 * after an `allowed: true`.
 *
 * Edge-safe: this file is reachable from the universal `index.ts` barrel. It
 * contains NO `node:*` imports and no top-level Node access.
 */

import { getRuntime } from "../init.js";
import { namespacedToolName } from "../instrumentation/mcp-stdio-patch.js";
import { markMcpCallEvaluated } from "../instrumentation/mcp-http.js";
import type {
  CedarToolCallClient,
  ToolCallEvaluation,
} from "../evaluation/cedar-client.js";

/** Input to {@link governMcpToolCall}. */
export interface GovernMcpToolCallInput {
  /** The MCP tool being invoked (bare tool name, e.g. `search`). */
  toolName: string;
  /** The MCP server's self-reported name; used to resolve/attribute the
   *  canonical `mcp/{server}/{tool}` action. */
  serverName?: string;
  /** The MCP server endpoint URL; used by central to resolve the server id. */
  serverUrl?: string;
  /** Transport hint. Default `"http"`. */
  transport?: "stdio" | "http";
  /** Session correlation id. Defaults to a stable per-process id (agent id +
   *  boot token) so every call in one agent run shares a single session row. */
  sessionId?: string;
  /** Tool-call arguments. Never sent as raw values to audit (keys only). */
  args?: unknown;
}

/** Result of {@link governMcpToolCall}. */
export interface GovernMcpToolCallResult {
  allowed: boolean;
  reason?: string;
}

/** Input to {@link reportMcpSession}. */
export interface ReportMcpSessionInput {
  /** Session correlation id. Defaults to the same stable per-process id
   *  {@link governMcpToolCall} uses, so `initialize`/`terminate` share the
   *  session row with the run's `call` events. */
  sessionId?: string;
  serverName?: string;
  serverUrl?: string;
  transport?: "stdio" | "http";
  event: "initialize" | "terminate";
}

/**
 * Stable per-process boot token. Combined with the resolved agent id it yields
 * a session id that is constant for the lifetime of this process, so all calls
 * in one agent run share a single "active session" row (the desired UX). Uses
 * only edge-safe primitives (no `node:crypto`) — this module ships in the
 * universal bundle.
 */
const BOOT_TOKEN = `${Date.now().toString(36)}${Math.random()
  .toString(36)
  .slice(2, 10)}`;

function defaultSessionId(agentId: string): string {
  return `mcp:${agentId}:${BOOT_TOKEN}`;
}

/** Argument KEYS only (never values — bodies can carry sensitive payloads). */
function argumentKeys(args: unknown): string[] {
  if (args && typeof args === "object" && !Array.isArray(args)) {
    return Object.keys(args as Record<string, unknown>).sort();
  }
  return [];
}

/**
 * Evaluate + audit an MCP tool call the host is about to execute.
 *
 * Fail-CLOSED when `init()` has not completed: returns
 * `{ allowed: false, reason: "agentum-not-initialized" }`. When initialised,
 * the decision comes from the shared evaluator (`evaluateToolCall`, PDP-first
 * with central fallback), which already applies the configured fail mode on
 * transport error — so an explicit fail-OPEN `init()` config is honoured there.
 *
 * On allow the call is marked via `markMcpCallEvaluated` so a wire-plane
 * interception of the SAME call (the MCP-HTTP interceptor) skips re-evaluating
 * and re-auditing it — no double-count across the host-call and wire planes.
 */
export async function governMcpToolCall(
  input: GovernMcpToolCallInput,
): Promise<GovernMcpToolCallResult> {
  const runtime = getRuntime();
  if (!runtime) {
    // Fail-CLOSED default: without init() there is no evaluator to consult.
    return { allowed: false, reason: "agentum-not-initialized" };
  }

  const transport = input.transport ?? "http";
  const sessionId = input.sessionId ?? defaultSessionId(runtime.agentId);
  const action = namespacedToolName(input.toolName, input.serverName ?? null);
  const evaluator = runtime.evaluator;

  const evalArgs: {
    toolName: string;
    arguments?: unknown;
    mcpServerUrl?: string;
    mcpServerName?: string;
  } = { toolName: action, arguments: input.args };
  if (input.serverUrl !== undefined && input.serverUrl.length > 0) {
    evalArgs.mcpServerUrl = input.serverUrl;
  }
  if (input.serverName !== undefined && input.serverName.length > 0) {
    evalArgs.mcpServerName = input.serverName;
  }

  let decision: ToolCallEvaluation;
  try {
    decision = await evaluator.evaluateToolCall(evalArgs);
  } catch (err) {
    // `evaluateToolCall` does not throw in normal use (fail modes are
    // internal). A defensive deny on the rare runtime-error case preserves
    // the fail-CLOSED posture.
    const reason = `agentum evaluator failure: ${(err as Error).message}`;
    emitAudit(evaluator, "deny", action, reason, transport, sessionId, input);
    return { allowed: false, reason };
  }

  const allowed = decision.decision === "allow";
  emitAudit(
    evaluator,
    allowed ? "allow" : "deny",
    action,
    decision.reason,
    transport,
    sessionId,
    input,
  );

  if (allowed) {
    // Suppress a duplicate evaluation/audit if the wire plane later observes
    // the SAME call the host is about to execute (mirrors the stdio patch).
    markMcpCallEvaluated(action, input.args);
    // Fire-and-forget session report; do NOT await in the hot path. The tool
    // is being executed (allow), so this increments the session's call count.
    void evaluator.reportMcpSession({
      sessionId,
      ...(input.serverUrl !== undefined ? { serverUrl: input.serverUrl } : {}),
      ...(input.serverName !== undefined
        ? { serverName: input.serverName }
        : {}),
      transport,
      event: "call",
      toolName: input.toolName,
    });
  }

  const result: GovernMcpToolCallResult = { allowed };
  if (decision.reason !== undefined) result.reason = decision.reason;
  return result;
}

function emitAudit(
  evaluator: Pick<CedarToolCallClient, "emitMcpAudit">,
  outcome: "allow" | "deny",
  action: string,
  reason: string | undefined,
  transport: "stdio" | "http",
  sessionId: string,
  input: GovernMcpToolCallInput,
): void {
  const detail: Record<string, unknown> = {
    tool: action,
    reason: reason ?? null,
    transport,
    source: "@lupid/agentum-sdk/mcp/govern",
    argument_keys: argumentKeys(input.args),
    endpoint: input.serverUrl ?? null,
    mcp_session_id: sessionId,
  };
  evaluator.emitMcpAudit({
    eventType: outcome === "deny" ? "mcp_tool_deny" : "mcp_tool_call",
    toolName: action,
    outcome,
    detail,
  });
}

/**
 * Report an MCP session lifecycle event (`initialize` / `terminate`) to
 * central so the console Sessions tab lights up. Best-effort: resolves without
 * throwing even when `init()` has not run or the report fails on the wire.
 */
export async function reportMcpSession(
  input: ReportMcpSessionInput,
): Promise<void> {
  const runtime = getRuntime();
  if (!runtime) return; // best-effort — never throw, even pre-init
  const transport = input.transport ?? "http";
  const sessionId = input.sessionId ?? defaultSessionId(runtime.agentId);
  await runtime.evaluator.reportMcpSession({
    sessionId,
    ...(input.serverUrl !== undefined ? { serverUrl: input.serverUrl } : {}),
    ...(input.serverName !== undefined ? { serverName: input.serverName } : {}),
    transport,
    event: input.event,
  });
}
