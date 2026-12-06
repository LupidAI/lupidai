/**
 * Example copilot harness — Express wrapper spawned by
 * `crates/agentum-integration-tests/tests/identity_schema_e2e.rs` to drive the
 * TypeScript SDK end-to-end against a live Lupid API + ClickHouse.
 *
 * Bootstraps the SDK via `agentum.init({ baseUrl, apiKey, manifest })`, then
 * exposes three HTTP endpoints over a port-0 OS-assigned socket:
 *
 *   - GET  /healthz                — readiness probe (200 once Express binds)
 *   - GET  /active-schema-version  — `{ version: <number> }` from `getActiveSchema().version`
 *   - POST /evaluate-tool-call     — `{ headers, context, tool, arguments? }`
 *                                     → wraps `CedarToolCallClient.evaluateToolCall`
 *                                     in `withAgentumContext({ dimensions: context })`
 *                                     and returns `{ decision, denyCode }`
 *
 * Stdout protocol: emits exactly `LISTENING:<port>` once Express binds so the
 * Rust parent can parse it. Env: `AGENTUM_BASE_URL`, `AGENTUM_API_KEY`,
 * `LUPID_MANIFEST_PATH`. `agentId` is sourced from the live `init()` runtime
 * (no env var required).
 */

import express, { Request, Response } from "express";
import {
  init,
  withAgentumContext,
  CedarToolCallClient,
  getActiveSchema,
} from "@lupid/agentum-sdk";

interface EvaluateToolCallBody {
  /** Documented for symmetry with the Rust test request shape. Not threaded
   *  into the SDK context today — header-sourced dimensions are pre-resolved
   *  by the Rust test and passed via `context`. */
  headers?: Record<string, string>;
  /** Dimension overrides for the ALS `dimensions` slot. */
  context?: Record<string, string>;
  tool: string;
  arguments?: unknown;
}

async function main(): Promise<void> {
  const baseUrl = process.env["AGENTUM_BASE_URL"];
  const apiKey = process.env["AGENTUM_API_KEY"];
  const manifest = process.env["LUPID_MANIFEST_PATH"];
  if (!baseUrl || !apiKey || !manifest) {
    console.error(
      "missing env: AGENTUM_BASE_URL / AGENTUM_API_KEY / LUPID_MANIFEST_PATH",
    );
    process.exit(1);
    return;
  }

  // Bootstrap the SDK — loads manifest, fetches live schema, starts the
  // S1-16 SSE subscriber so schema-version bumps reload in-process.
  // `process.env["AGENTUM_AGENT_NAME"]` must already be set by the parent.
  const runtime = await init({ baseUrl, apiKey, manifest });

  // `CedarToolCallClient` is what the autopatched interceptors and LangChain
  // `enforceAllTools` ultimately call into. Re-using it directly keeps this
  // harness a thin wrapper rather than simulating an LLM call.
  const client = new CedarToolCallClient({
    baseUrl,
    apiKey,
    agentId: runtime.agentId,
    failMode: "deny",
  });

  const app = express();
  app.use(express.json());

  app.get("/healthz", (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.get("/active-schema-version", (_req: Request, res: Response) => {
    try {
      const version = getActiveSchema().version;
      res.json({ version });
    } catch (e) {
      res.status(503).json({ error: (e as Error).message });
    }
  });

  app.post("/evaluate-tool-call", async (req: Request, res: Response) => {
    const body = req.body as EvaluateToolCallBody;
    try {
      const outcome = await withAgentumContext(
        { dimensions: body.context ?? {} },
        async () => {
          return client.evaluateToolCall({
            toolName: body.tool,
            arguments: body.arguments,
          });
        },
      );
      res.json({
        decision: outcome.decision,
        denyCode: outcome.denyCode ?? null,
      });
    } catch (e) {
      res.status(500).json({ error: (e as Error).message });
    }
  });

  // Port 0 → OS-assigned. The Rust parent parses `LISTENING:<port>` from
  // stdout (matched exactly once, anywhere on stdout).
  const server = app.listen(0, "127.0.0.1", () => {
    const addr = server.address();
    if (addr !== null && typeof addr === "object") {
      process.stdout.write(`LISTENING:${addr.port}\n`);
    }
  });

  process.on("SIGTERM", () => {
    server.close(() => process.exit(0));
  });
  process.on("SIGINT", () => {
    server.close(() => process.exit(0));
  });
}

main().catch((e) => {
  console.error("harness failed:", e);
  process.exit(1);
});
