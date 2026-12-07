# Changelog

All notable changes to Agentum are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Changed (licence)
- Lupid is now source-available under the Lupid Personal and Internal Use License 1.0.0 (`LICENSE`), replacing Apache-2.0. Personal use and a company's internal business use, including changes for those purposes, are permitted; selling, redistributing, or offering Lupid to others as a hosted or managed service are not. The client SDKs (`sdk/`) and the tunnel wire-protocol crate (`crates/agentum-shield-tunnel-protocol/`) stay Apache-2.0, each with its own `LICENSE`. Package metadata (`Cargo.toml`, `package.json`) and the OpenAPI `info.license` now name the new licence.

### Added
- **R01 (High):** Argument-level governance of shell commands on the endpoint plane. The shield-proxy Gate-2 shell check runs on the new tree-sitter analyzer (`evaluate_shell_call_v2`). Every program a `bash` tool call would run becomes its own Cedar request with facts about its arguments, including programs inside pipes, `$(...)`, loops, functions, `sudo`, `xargs`, `find -exec`, `sh -c`, and the commands inside `aws ssm send-command` and `ssh host '...'`.
  - New Cedar action ids: `tool:bash:<program>`, `tool:bash:<program>:<verb>` (for example `tool:bash:kubectl:get`, `tool:bash:aws:ec2:describe-instances`), `tool:bash:@ssm:<program>` for remote commands, and `tool:bash:@unanalyzable` for a command Lupid cannot fully analyse (with `reasons` such as `dynamic_command_name`, `dynamic_eval`, `sources_file`). `tool:bash:*` covers every form except `@unanalyzable`, which must be named explicitly.
  - New context facts (`files.*`, `net.*`, `kube.*`, `aws.*`, `remote.*`, `db.*`, `code.*`, `floor`, `cwd`) and per-sub-action audit detail. Audit facts are redacted by the same masker as the command text.
  - New example policies in `deploy/onprem-single-tenant/policies/`: an observe-only policy (never blocks) and an argument-level allow-list policy.
  - Endpoint observed-commands, simulate and allow-commands (api) serve the v2 model. Observed rows carry the latest facts and v2 reason codes.
- **L07 (Medium):** Agent-scoped API keys are now a first-class, opt-in option of `POST /api/v1/agents`. Set `mint_scoped_key: true` (and optionally `scoped_key_expires_at` as RFC 3339) to receive an `api_key.plaintext_key` bound to the new agent's UUID alongside the existing `session_jwt`. The minted role is hard-clamped to `Operator` regardless of the caller's role. The `max_api_keys` quota is checked **before** the agent insert (no orphan agents on quota breach). Backward-compatible: omitting the flag preserves the pre-L07 response shape. See [`ADR-0012`](docs/decisions/ADR-0012-agent-scoped-api-keys-default.md).

### Changed
- **R01 (High):** Observe posture on the endpoint is audit-only. It no longer blocks request-side DLP, MCP `tools/call` or WebSocket connects; a softened deny is recorded as allowed with `would_block` and the reason. The kill switch (`agent_suspended`, `deny_agent_inactive`) and an unbound principal still block. The default Observe TTL is now 24 h (was 5 min). `AGENTUM__POSTURE_TTL_SECS` still overrides it; the floor is 60 s. A stale bundle logs a warning every 5 minutes.
- **R01 (High, behaviour change for default devices):** the endpoint default policy template gains one `forbid` over analyzer floor codes (the 19 legacy codes), and a stored policy that is byte-identical to the previous template is served as the new rendering. Net effect on the default baseline:
  - Relaxed (refused before only because the old parser could not analyse them, now analysed and allowed under the `tool:bash:*` hatch): `$(...)`, backticks and `$VAR` arguments, `for` / `while` / `if` / functions, `cd x && ...`, non-dangerous `VAR=x` prefixes, and brace words such as `cat {a,b}.txt`.
  - Tightened (allowed before, now denied): wrappers are unwrapped, so the floor applies through `sudo`, `watch` and `sh -c`. A command that is `@unanalyzable` (piping into a shell, running a script file, an interactive shell, a syntax error) is outside the hatch and denied.
  - Unchanged: every command the old parser refused for a security reason (output redirects, procfs/environ reads, kubectl credential flags, `~user` paths, `cd /proc` then relative reads, `systemctl -H/-M`, and so on) is still denied through the floor codes.
- **R01 (Medium):** The bundled argument-level example policy is now an allow-list. `whoami`, `id`, `sort`, and writes into `/tmp` scratch are allowed, and `write` is a permitted tool. Name-level forbids such as `curl`, `base64`, `kubectl delete` and `git push` are replaced by argument conditions and by the section 9 belt-and-braces forbids, which keep destructive and privileged actions denied even under a broad `tool:bash:*` permit.
- **L07 (Medium):** `kill_agent` and `quarantine_agent` now revoke the target agent's scoped API keys in addition to JWTs (ghost-credential cleanup via `revoke_scoped_keys_for_agent`). `suspend_agent` deliberately does **not** revoke API keys — Suspend is a reversible operational pause; the defense-in-depth gap is closed at the SDK route layer by L07e's `require_sdk_agent` extractor (`crates/agentum-api/src/routes/sdk.rs`).
- **L07 (internal):** `POST /admin/api-keys` now mints via the shared crate-private `mint_api_key_row` helper. No behavioural change — the same plaintext / Argon2 / fingerprint / `ApiKeyMinted` audit emit happens once per call. Future mint sites (D11 rotation, M03 metering) call this helper instead of duplicating logic.
- **R01 (Low):** the console describes endpoint Observe as audit-only (posture card, chip hints, empty state) and the observed-commands status predicts `would_block` for every non-allowed command under Observe.

### Fixed
- **R01 (Medium):** the audit credential masker no longer treats a Cedar action id such as `tool:bash:@ssm:mongosh` as URL userinfo, so a decision `reason` keeps the action it names. Real `user:pass@host` credentials are still masked.
- **R01 (Medium):** `AWS_DATA_PATH` is a dangerous environment variable for the shell analyzer (floor `dangerous_env`), so a staged botocore data directory can no longer redirect an allowed `aws` call.

---

## [1.0.0] — 2026-05-05

v1.0 hardens authn/authz, flips the default deployment posture to safe-by-default,
expands TS SDK provider coverage, and ships OSS-readiness artifacts. **Breaking
changes are flagged inline.**

### Security
- **B1 (Critical):** `api_key_middleware` no longer falls back to `SYSTEM_TENANT` when a DB-backed API key carries an empty `tenant_id`. The legacy YAML/HMAC path retains the fallback; DB keys now refuse the request.
- **B2 (Critical):** Suspending an agent now revokes its active JWTs by adding the agent to the auth blocklist. Suspended agents stop authenticating immediately rather than at natural token expiry.
- **B3 (Critical):** Malformed `@advice("require_hitl:...")` annotations are now rejected at policy LOAD via `parse_require_hitl` returning `Result<HitlAdvice, AdviceParseError>` and `validate_advice_annotations` running at every install boundary. Previously a typo silently downgraded HITL to a hard deny.
- **B4 (High):** `/sdk/register` enforces the tier `max_agents` quota on the slow path (new-row creation) via `enforce_numeric_quota`, mirroring `register_agent`. Strict-mode breach → 422; default mode is `Advisory` (warning only). Closes the billing-leak gap.
- **B5 (Medium):** Four SDK-route `matches!` allowlists in `routes/sdk.rs` now admit `Role::Owner` alongside Admin / Operator / SuperAdmin.

### Changed
- **D1 (Critical-operational):** DB pool config is now operator-tunable via `AGENTUM_DB_POOL_MAX` / `AGENTUM_DB_POOL_MIN` / `AGENTUM_DB_POOL_ACQUIRE_MS`. Defaults preserve the previous hardcoded `max=20, min=2, acquire=3s`.
- **Breaking — D4 (High):** Default deployment posture flipped from `gateway_mode: observe` + DLP `warn-all` to `gateway_mode: enforce` + DLP `block` at high/critical severities. Upgrading operators who relied on permissive defaults must explicitly set `gateway_mode: "observe"` in `agentum.yaml` and `AGENTUM_DLP_ACTION_HIGH=warn` / `AGENTUM_DLP_ACTION_CRITICAL=warn` in environment to preserve pre-v1.0 behavior. See README "Upgrading from pre-v1.0" and ADR-0007.
- **D3 (Medium):** Audit→alert bridge now logs `RecvError::Lagged` at WARN with a `agentum_audit_broadcast_lagged_total{subscriber="alert_bridge"}` counter; broadcast capacity raised from 16,384 to 32,768 to absorb burst spikes.

### Added
- **A1 (High):** Cohere and Gemini `classifyUrl` branches in the TS SDK fetch interceptor. Tool-call denial now works on these providers in the SDK plane. (Gateway/MITM-plane parity is post-v1.)
- **A2 (High):** Anthropic SDK patch now rewrites `stop_reason: "tool_use"` → `"end_turn"` on full deny, mirroring the Rust gateway's `rewrote_tool_use_to_text` path in `crates/agentum-llm-filter/src/sse.rs`.
- **A3 (Medium → High under Compound C):** MCP stdio patch routes `require()` through a lazy CJS-bridge so it no longer throws `ReferenceError` under pure-ESM consumers. `AGENTUM_GATEWAY` env var deprecated in favor of `AGENTUM_BASE_URL`; the legacy var still works with a one-shot deprecation warning.
- **A4 (Medium):** Every plain-text non-streaming OpenAI completion now produces one post-flight observe-prompt audit event (`params.kind = "plaintext_completion"`). Closes the gap where only tool-call turns left audit rows. **Volume note:** expected to increase audit volume by ~1–2 orders of magnitude over the previous tool-call-only emission; sampling deferred.
- **A5 (Medium → High for edge customers):** `instrumentation/context.ts` and `node-http-interceptor.ts` lazy-load their `node:*` imports so the SDK's universal entry no longer crashes at module-load on Vercel Edge / Cloudflare Workers. Supported runtimes: Node ≥ 18, Vercel Edge, Cloudflare Workers (browser remains out of scope).

### Fixed
- **E1 (Minor):** Removed two demo artifacts from the repo root (`Audit Console _standalone_.html`, `breach_investigation_hipaa_view.png`).
- **E3 (High):** OSS-readiness artifacts — CHANGELOG v1.0 entry, README factual fixes (audit store is ClickHouse only, see ADR-0001) plus Known Limitations and community cross-links, `.env.example` placeholder for `ZITADEL_ADMIN_PASSWORD`, CONTRIBUTING.md SPDX header hook.

### Deferred (post-v1)
- **C1, C2, C3, C4:** Endpoint / MITM plane (C1 HTTP/2 response-side gates, C2 forward-before-detect ordering on the non-LLM splice path, C3 OpenAI Responses API streaming, C4 Anthropic `server_tool_use` / `mcp_tool_use` handling). The endpoint plane was out of scope for v1; SDK-plane parity ships in v1.0 (A1–A5).
- **D2:** Cross-process Cedar policy reload (FS watcher + LISTEN/NOTIFY). Tracked for v1.1.
- Per-file SPDX header backfill across the codebase (CONTRIBUTING.md hook prepares the ground; mechanical PR deferred).
- Sampling/aggregation strategy for the new A4 plain-text audit volume.

### Added (other)
- Comprehensive project documentation (`docs/`) covering installation, architecture, API reference, components, SDK guides, deployment, security, and development.
- `SECURITY.md` — vulnerability reporting policy and disclosure timeline.
- `CODE_OF_CONDUCT.md` — Contributor Covenant v2.1.
- `CONTRIBUTING.md` — full contribution guide (setup, conventions, migration rules, PR process).
- `SUPPORT.md` — where to get help.
- `NOTICE` — third-party attribution file (Apache 2.0 requirement).
- GitHub issue templates (bug report, feature request).
- GitHub pull request template.

---

## [0.3.0] — 2025-04-05

### Added
- Vault: credential management with AES-256-GCM encryption, lease issuance and revocation
- Vault: lease expiry background job with `vault.lease_expired` audit events
- Vault backend trait (`SecretBackend`) with static (PostgreSQL) implementation; stubs for AWS Secrets Manager, Azure Key Vault, HashiCorp Vault
- Gateway: Aho-Corasick PII/PHI scanner with adaptive sampling (1-in-1000 after 1000 clean responses)
- Gateway: `BufferPool` for zero-allocation request/response body handling
- Gateway: per-tunnel memoization (`TunnelMemo`) — skips auth/authz on repeated identical requests
- PDP sidecar (`agentum-pdp`): local Cedar evaluation with papaya::HashMap lock-free cache, ArcSwap hot-swap, generational cache invalidation
- Multi-tenancy: row-level isolation with `tenant_id` on all tables, composite indexes, RLS as defense-in-depth
- RBAC: `viewer` / `operator` / `admin` / `superadmin` roles with per-endpoint enforcement
- HITL: human-in-the-loop approval gate via Cedar `requiresHITL` attribute, SSE push to dashboard, configurable timeout
- ScyllaDB hot-path session store (optional)
- ClickHouse audit sink (optional, alongside PostgreSQL)
- Redis pub/sub for kill switch propagation across gateway instances (<3s propagation)

### Changed
- Gateway: replaced per-request allocations with pre-allocated `BufferPool`
- Audit: `FlightRecorder` now batches up to 500 events or 1s, whichever comes first
- Sessions: Ed25519 JWT signing now default (HS256 still supported for compatibility)

### Fixed
- Gateway: CONNECT tunnel for non-standard ports (non-443) now handled correctly
- Auth: XOR8 bloom filter false-positive rate reduced by using full JTI bytes (not truncated)
- Vault: lease TTL now correctly computed from issue time, not request receipt time

---

## [0.2.0] — 2025-03-15

### Added
- HTTPS MITM gateway (`:7070`) with TLS interception via `rcgen` on-the-fly certificates
- Cedar policy engine integration (`agentum-authz`) — `is_authorized()` evaluation per request
- JWT authentication middleware (`agentum-authn`) — Ed25519 + HS256, bloom filter revocation
- Kill switch: `POST /api/v1/agents/{id}/kill` — revokes all sessions, propagates via Redis
- Agent shadow mode: traffic observation without enforcement (`AGENTUM_ENFORCE_MODE=observe`)
- Audit event pipeline (`agentum-audit`) — async FlightRecorder, PostgreSQL sink
- MCP gateway (`:7072`) — JSON-RPC 2.0 proxy with circuit breaker and per-tool Cedar authz
- Session management: issue, list, end, JWT replay
- Capability tokens: scoped delegation with HMAC-SHA256 signed claims

### Changed
- API: all endpoints now require `X-Agentum-Operator` HMAC header (previously bearer token)
- Database: migrated from single `agents` table to normalized schema (sessions, policies, audit_events, alerts)

### Fixed
- Frontend: BFF proxy correctly forwards response headers from Rust API
- Auth: time window check now allows ±1 window to handle clock skew

---

## [0.1.0] — 2025-03-01

### Added
- Initial release
- Axum REST API (`:7071`) with PostgreSQL backend
- Agent registration with Ed25519 keypair generation
- Basic Cedar policy storage (per-agent `.cedar` files)
- Next.js 16 dashboard with React 19
- Docker Compose setup with PostgreSQL
- `agentum-sdk` Rust crate: Tower middleware, `SessionGuard`, proxy configuration
- Python SDK: `httpx` and `requests` proxy integration
- TypeScript SDK: `axios` and `fetch` proxy integration

---

[Unreleased]: https://github.com/LupidAI/lupidai/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/LupidAI/lupidai/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/LupidAI/lupidai/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/LupidAI/lupidai/releases/tag/v0.1.0
