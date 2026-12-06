# acme-copilot-harness

Internal Node application spawned by the Rust integration test
[`identity_schema_e2e.rs`](../../identity_schema_e2e.rs) (S1-15). Not a
shipping product. Drives the TypeScript SDK end-to-end against a live Lupid
API + ClickHouse so the multi-dimension happy path can be asserted as a single
runnable test.

On startup it calls `agentum.init({ baseUrl, apiKey, manifest })`, then
serves three endpoints on an OS-assigned port (`LISTENING:<port>` is
emitted to stdout so the Rust parent can parse it):

- `GET  /healthz` — readiness
- `GET  /active-schema-version` — returns the live tenant-schema version
- `POST /evaluate-tool-call` — wraps `CedarToolCallClient.evaluateToolCall`
  in `withAgentumContext({ dimensions: body.context })`

Env vars consumed: `AGENTUM_BASE_URL`, `AGENTUM_API_KEY`,
`LUPID_MANIFEST_PATH` (plus whatever else `init()` requires, e.g.
`AGENTUM_AGENT_NAME`). The `agentId` is taken from the `init()` runtime
return value — no separate env var.

Build: `npm install && npm run build`. The Rust test handles this lazily
(skips when `dist/index.js` is fresher than `src/index.ts`); set
`LUPID_SDK_HARNESS_SKIP_NPM=1` to bypass the npm-install step entirely
when iterating locally.
