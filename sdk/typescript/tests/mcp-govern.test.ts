/**
 * S5-B — `governMcpToolCall` / `reportMcpSession` host-app entrypoints.
 *
 * These are the module-identity-proof public API a host application calls at
 * its MCP tool-execution chokepoint (independent of which copy of
 * `@modelcontextprotocol/sdk` the host resolves).
 *
 * Test transport: `fetchImpl` injection into `init()` — the same convention
 * `tests/init.test.ts` and `tests/cedar-client-pdp.test.ts` use ("No nock —
 * those tests don't use it either"). `init()` accepts a custom `fetchImpl`
 * that the shared evaluator threads through EVERY outbound call (evaluate,
 * audit ingest, AND the new sessions/report), so a routed fetch captures all
 * HTTP without real network and without the SSE-subscriber open-handle
 * flakiness a nock setup would introduce here. No outbound request escapes the
 * router (unrouted URLs throw).
 *
 * Coverage (per spec):
 *   (a) allow  → { allowed: true }, one `mcp_tool_call` audit, one session
 *       report `event:"call"`.
 *   (b) deny   → { allowed: false }, one `mcp_tool_deny` audit, NO session
 *       report (the tool was not executed).
 *   (c) not-initialized → fail-CLOSED { allowed:false,
 *       reason:"agentum-not-initialized" }, zero HTTP.
 *   (d) session-report HTTP 500 → `governMcpToolCall` still resolves with the
 *       decision (reporting is best-effort).
 */

import {
  init,
  _resetForTests,
  getRuntime,
  governMcpToolCall,
  reportMcpSession,
} from "../src/index";

function silentLogger(): Pick<Console, "log" | "warn" | "error"> {
  return { log: () => {}, warn: () => {}, error: () => {} };
}

interface CapturedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

interface RouterOptions {
  /** central `/sdk/evaluate-tool-call` decision. Default "allow". */
  decision?: "allow" | "deny";
  /** HTTP status for `/mcp/sessions/report`. Default 200. */
  sessionReportStatus?: number;
}

function normalizeHeaders(h: RequestInit["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  if (!h) return out;
  if (Array.isArray(h)) {
    for (const pair of h) {
      const k = pair[0];
      const v = pair[1];
      if (typeof k === "string" && typeof v === "string") {
        out[k.toLowerCase()] = v;
      }
    }
  } else if (typeof Headers !== "undefined" && h instanceof Headers) {
    h.forEach((v, k) => (out[k.toLowerCase()] = v));
  } else {
    for (const [k, v] of Object.entries(h)) out[k.toLowerCase()] = String(v);
  }
  return out;
}

function makeRoutedFetch(
  capture: CapturedCall[],
  opts: RouterOptions = {},
): typeof fetch {
  return (async (input: string | URL, reqInit?: RequestInit) => {
    const url = String(input);
    const method = (reqInit?.method ?? "GET").toUpperCase();
    let body: unknown;
    if (typeof reqInit?.body === "string") {
      try {
        body = JSON.parse(reqInit.body);
      } catch {
        body = reqInit.body;
      }
    }
    capture.push({
      url,
      method,
      headers: normalizeHeaders(reqInit?.headers),
      body,
    });

    const json = (status: number, payload: unknown): Response =>
      ({
        ok: status < 400,
        status,
        json: () => Promise.resolve(payload),
        text: () => Promise.resolve(JSON.stringify(payload)),
        headers: { get: () => "application/json" },
      }) as unknown as Response;

    if (url.endsWith("/api/v1/sdk/register") && method === "POST") {
      return json(200, {
        agent_id: "agent-s5b",
        tenant_id: "tenant-s5b",
        created: true,
      });
    }
    if (/\/api\/v1\/agents\/[^/]+\/schema$/.test(url) && method === "GET") {
      return json(200, {
        tenant_id: "tenant-s5b",
        version: 1,
        definition: { version: 1, dimensions: [] },
      });
    }
    if (url.endsWith("/api/v1/sdk/evaluate-tool-call") && method === "POST") {
      const decision = opts.decision ?? "allow";
      return json(200, {
        decision,
        ttl_ms: 0,
        ...(decision === "deny" ? { reason: "no matching allow rule" } : {}),
      });
    }
    if (url.endsWith("/api/v1/audit/ingest") && method === "POST") {
      return json(200, { ok: true });
    }
    if (url.endsWith("/api/v1/mcp/sessions/report") && method === "POST") {
      return json(opts.sessionReportStatus ?? 200, { ok: true });
    }
    throw new Error(`unrouted URL in test fetch: ${method} ${url}`);
  }) as unknown as typeof fetch;
}

const ENV_BASE = {
  AGENTUM_BASE_URL: "http://gateway:7071",
  AGENTUM_API_KEY: "ak_s5b_test",
  AGENTUM_AGENT_NAME: "mcp-govern-test",
};

async function initWith(fetchImpl: typeof fetch): Promise<void> {
  await init({
    env: ENV_BASE,
    fetchImpl,
    logger: silentLogger(),
    // Additive host entrypoint under test — no need to install the prototype
    // patches / interceptors.
    disableAutoPatch: true,
  });
}

function auditEvents(capture: CapturedCall[]): Array<Record<string, unknown>> {
  return capture
    .filter((c) => c.url.endsWith("/api/v1/audit/ingest"))
    .map((c) => c.body as Record<string, unknown>);
}

function sessionReports(capture: CapturedCall[]): CapturedCall[] {
  return capture.filter((c) => c.url.endsWith("/api/v1/mcp/sessions/report"));
}

describe("governMcpToolCall / reportMcpSession (S5-B)", () => {
  beforeEach(async () => {
    await _resetForTests();
  });
  afterEach(async () => {
    // Drain the fire-and-forget audit + session-report POSTs so they don't
    // race the test boundary.
    await getRuntime()?.evaluator.flushPendingAudits();
    await _resetForTests();
  });

  it("(a) allow → { allowed:true }, one mcp_tool_call audit, one session report call", async () => {
    const capture: CapturedCall[] = [];
    await initWith(makeRoutedFetch(capture, { decision: "allow" }));

    const result = await governMcpToolCall({
      toolName: "search",
      serverName: "docs",
      serverUrl: "https://mcp.example.com/rpc",
      transport: "http",
      args: { query: "hello", limit: 5 },
    });
    expect(result).toEqual({ allowed: true });

    await getRuntime()!.evaluator.flushPendingAudits();

    const mcpCalls = auditEvents(capture).filter(
      (e) => e.event_type === "mcp_tool_call",
    );
    expect(mcpCalls).toHaveLength(1);
    // canonical `{tool}_mcp_{server}` action attribution
    expect(mcpCalls[0]!.tool).toBe("search_mcp_docs");
    const detail = mcpCalls[0]!.detail as Record<string, unknown>;
    expect(detail.transport).toBe("http");
    // argument KEYS only — never values.
    expect(detail.argument_keys).toEqual(["limit", "query"]);
    expect(detail).not.toHaveProperty("query");

    const reports = sessionReports(capture);
    expect(reports).toHaveLength(1);
    expect(reports[0]!.headers["x-api-key"]).toBe("ak_s5b_test");
    expect(reports[0]!.headers.authorization).toBeUndefined();
    const body = reports[0]!.body as Record<string, unknown>;
    expect(body.event).toBe("call");
    expect(body.tool_name).toBe("search");
    expect(body.transport).toBe("http");
    expect(body.mcp_server_url).toBe("https://mcp.example.com/rpc");
    expect(typeof body.session_id).toBe("string");
  });

  it("(b) deny → { allowed:false }, mcp_tool_deny audit, no session report", async () => {
    const capture: CapturedCall[] = [];
    await initWith(makeRoutedFetch(capture, { decision: "deny" }));

    const result = await governMcpToolCall({
      toolName: "delete_all",
      serverName: "docs",
      args: { confirm: true },
    });
    expect(result.allowed).toBe(false);
    expect(result.reason).toBe("no matching allow rule");

    await getRuntime()!.evaluator.flushPendingAudits();

    const denies = auditEvents(capture).filter(
      (e) => e.event_type === "mcp_tool_deny",
    );
    expect(denies).toHaveLength(1);
    expect(denies[0]!.tool).toBe("delete_all_mcp_docs");

    // The tool was NOT executed → no session-report "call" event.
    expect(sessionReports(capture)).toHaveLength(0);
  });

  it("(c) not initialized → fail-CLOSED, zero HTTP", async () => {
    // No init() this test.
    expect(getRuntime()).toBeUndefined();
    const result = await governMcpToolCall({ toolName: "search" });
    expect(result).toEqual({
      allowed: false,
      reason: "agentum-not-initialized",
    });
  });

  it("(d) session-report HTTP 500 → still resolves with the decision", async () => {
    const capture: CapturedCall[] = [];
    await initWith(
      makeRoutedFetch(capture, {
        decision: "allow",
        sessionReportStatus: 500,
      }),
    );

    const result = await governMcpToolCall({
      toolName: "search",
      serverName: "docs",
      args: { q: "x" },
    });
    // The best-effort session report failing must not change the decision.
    expect(result).toEqual({ allowed: true });

    await getRuntime()!.evaluator.flushPendingAudits();
    // The report WAS attempted (and returned 500) — best-effort swallow.
    expect(sessionReports(capture)).toHaveLength(1);
    expect((sessionReports(capture)[0]!.body as Record<string, unknown>).event).toBe(
      "call",
    );
  });

  it("reportMcpSession posts an initialize event with X-API-Key auth", async () => {
    const capture: CapturedCall[] = [];
    await initWith(makeRoutedFetch(capture));

    await reportMcpSession({
      sessionId: "sess-1",
      serverName: "docs",
      serverUrl: "https://mcp.example.com/rpc",
      transport: "http",
      event: "initialize",
    });

    const reports = sessionReports(capture);
    expect(reports).toHaveLength(1);
    expect(reports[0]!.headers["x-api-key"]).toBe("ak_s5b_test");
    expect(reports[0]!.headers.authorization).toBeUndefined();
    const body = reports[0]!.body as Record<string, unknown>;
    expect(body.event).toBe("initialize");
    expect(body.session_id).toBe("sess-1");
    expect(body.mcp_server_name).toBe("docs");
  });

  it("reportMcpSession is a no-op (no throw) when not initialized", async () => {
    expect(getRuntime()).toBeUndefined();
    await expect(
      reportMcpSession({ sessionId: "sess-x", event: "terminate" }),
    ).resolves.toBeUndefined();
  });
});
