# LLM Tool Call Filter

The LLM Tool Call Filter is a network-level interception layer that monitors and controls AI agent interactions with LLM APIs. It operates as part of the Agentum local agent binary — a single process that intercepts HTTPS traffic, inspects LLM requests and responses, evaluates tool calls against Cedar policies, and ships audit events to the central dashboard.

---

## Architecture

```
AI Agent (Claude Code, Python SDK, any framework)
    │
    │  connect(api.anthropic.com:443)
    │
    ▼
┌───────────────────────────────────────────────────────┐
│  AGENTUM LOCAL AGENT (single binary)                  │
│                                                       │
│  ┌─ Interception Layer ─────────────────────────────┐ │
│  │  iptables REDIRECT (IPv4 + IPv6) → port 7073    │ │
│  │  UDP:443 DROP (blocks QUIC/HTTP3 bypass)         │ │
│  │  Transparent proxy: MITM + H1.1 for LLM hosts   │ │
│  │  TCP passthrough for non-LLM hosts               │ │
│  └──────────────────────────────────────────────────┘ │
│                                                       │
│  ┌─ Request Pipeline ──────────────────────────────┐  │
│  │  1. SNI peek → detect host                      │  │
│  │  2. TLS MITM (Agentum Local CA)                 │  │
│  │  3. HTTP parse → detect LLM by PATH:            │  │
│  │     /v1/messages → Anthropic                    │  │
│  │     /v1/chat/completions → OpenAI               │  │
│  │     /v1/responses → OpenAI Responses API        │  │
│  │  4. confirm_llm_request() → validate body       │  │
│  │  5. strip_accept_encoding() → prevent gzip      │  │
│  │  6. Forward to upstream                         │  │
│  └──────────────────────────────────────────────────┘  │
│                                                       │
│  ┌─ Response Pipeline ─────────────────────────────┐  │
│  │  7. Parse response (JSON or SSE streaming)      │  │
│  │  8. Extract tool calls:                         │  │
│  │     - tool_use / server_tool_use / mcp_tool_use │  │
│  │     - tool_calls[] / function_call (deprecated) │  │
│  │     - 12 Responses API output types             │  │
│  │  9. Two-gate evaluation:                        │  │
│  │     Gate 1: declared_tools (JWT claim)           │  │
│  │     Gate 2: Cedar policy (in-memory PDP)         │  │
│  │  10. Rewrite: strip blocked tool calls          │  │
│  │  11. Stream to client (SSE chunk-by-chunk)      │  │
│  └──────────────────────────────────────────────────┘  │
│                                                       │
│  ┌─ Background Tasks ──────────────────────────────┐  │
│  │  PolicySync: pulls from gateway every 30s       │  │
│  │  AuditShipper: ships events to gateway every 5s │  │
│  └──────────────────────────────────────────────────┘  │
│                                                       │
│  ┌─ Self-Protection ───────────────────────────────┐  │
│  │  PR_SET_DUMPABLE=0 (anti-ptrace)                │  │
│  │  PR_SET_NO_NEW_PRIVS=1 (anti-escalation)        │  │
│  │  Orphaned iptables cleanup on startup           │  │
│  │  Runs as separate UID (agentum system user)     │  │
│  └──────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────┘
    │                              │
    │ Policy pull (every 30s)      │ Audit push (every 5s)
    ▼                              ▼
┌───────────────────────────────────────────────────────┐
│  CENTRAL GATEWAY (Docker stack)                       │
│                                                       │
│  GET  /api/v1/policies/{agent_id} → Cedar policies   │
│  POST /api/v1/audit/ingest        → ClickHouse       │
│  POST /api/v1/policies/reload     → hot-reload       │
│                                                       │
│  Dashboard :3000 → shows all audit events real-time  │
└───────────────────────────────────────────────────────┘
```

---

## Installation

### Prerequisites

- Linux (kernel 4.18+ for eBPF, 2.6+ for iptables)
- Docker stack running (`docker-compose up -d`)
- Rust toolchain (for building from source)

### Build

```bash
cargo build -p agentum-gateway    # dev mode (debug binary)
```

### Start Interception

```bash
# One command — installs CA cert, sets up iptables, starts proxy
sudo ./scripts/intercept.sh start

# Watch live
tail -f /tmp/agentum-intercept.log
```

### Stop and Uninstall

```bash
# Removes all iptables rules, kills proxy, removes CA from trust store
sudo ./scripts/intercept.sh stop

# Remove build artifacts
cargo clean
```

Nothing is installed system-wide permanently. `stop` removes everything.

---

## How It Works

### 1. Traffic Interception

The local agent intercepts all outbound HTTPS traffic using iptables:

```
iptables  -t nat -A OUTPUT -m owner --uid-owner <uid> -p tcp --dport 443 -j REDIRECT --to-ports 7073
ip6tables -t nat -A OUTPUT -m owner --uid-owner <uid> -p tcp --dport 443 -j REDIRECT --to-ports 7073
iptables  -A OUTPUT -m owner --uid-owner <uid> -p udp --dport 443 -j DROP
ip6tables -A OUTPUT -m owner --uid-owner <uid> -p udp --dport 443 -j DROP
```

- IPv4 + IPv6 coverage
- UDP:443 blocked (forces HTTP/2 over TCP instead of QUIC/HTTP3)
- Scoped to the agent's UID (other users unaffected)
- The proxy runs as a different UID (`agentum` system user) so its own traffic is not intercepted

### 2. LLM Detection

Detection happens on the HTTP **request path** after TLS decryption — not on the hostname. This covers every provider universally:

| Path | Format |
|------|--------|
| `/v1/messages` | Anthropic |
| `/v1/chat/completions` | OpenAI (and all compatible: Groq, Together, Fireworks, Mistral, DeepSeek, OpenRouter, vLLM, Ollama, LiteLLM, etc.) |
| `/v1/responses` | OpenAI Responses API |

The `confirm_llm_request()` function validates the request body (`model` + `messages` fields) to prevent false positives on non-LLM APIs that share the same path.

### 3. Tool Call Parsing

Every tool call type is parsed:

**Anthropic:**
- `tool_use` — standard client tool calls
- `server_tool_use` — server tools (web_search, code_execution)
- `mcp_tool_use` — MCP connector tools

**OpenAI Chat Completions:**
- `tool_calls[]` — current format
- `function_call` — deprecated format (still supported)

**OpenAI Responses API (12 types):**
- `function_call`, `computer_call`, `mcp_call`, `local_shell_call`, `shell_tool_call`, `custom_tool_call`, `web_search`, `file_search_call`, `code_interpreter_call`, `image_generation_call`, `apply_patch_call`, `tool_search_call`

### 4. Two-Gate Policy Evaluation

Each tool call passes through two gates:

```
Gate 1: declared_tools (from JWT claims)
    ├── Exact match: "get_weather" == "get_weather"
    ├── Wildcard prefix: "stripe.*" matches "stripe.charges.create"
    ├── Match-all: "*" matches everything
    └── FAIL → blocked, Gate 2 skipped (short-circuit)

Gate 2: Cedar policy (in-memory PDP)
    ├── Action format: Agentum::Action::"tool:<name>"
    ├── Cache hit: ~200ns (papaya lock-free HashMap)
    ├── Cache miss: ~0.5ms (full Cedar evaluation)
    └── FAIL → blocked
```

### 5. Response Rewriting

Blocked tool calls are stripped from the response:

- **Anthropic**: removes `tool_use` blocks from `content[]`; fixes `stop_reason` to `end_turn` if all removed
- **OpenAI**: removes from `tool_calls[]`; fixes `finish_reason` to `stop` if all removed
- **Paired results**: when a tool call is blocked, its result block (e.g. `web_search_tool_result`) is also removed

### 6. SSE Streaming

For streaming responses (SSE):
- Non-tool events: forwarded immediately (zero added latency)
- Tool call events: buffered until the tool call is complete, then evaluated
- Allowed: buffered events flushed to client
- Blocked: buffered events discarded (client never sees them)

### 7. Policy Sync

When connected to the central gateway:

```bash
export AGENTUM__GATEWAY_API_URL=http://gateway:7071
export AGENTUM__AGENT_JWT=<jwt>
export AGENTUM__AGENT_ID=<uuid>
```

- **Every 30 seconds**: pulls `GET /api/v1/policies/{agent_id}` from the gateway
- Writes to local disk as cache
- Hot-reloads the in-memory Cedar PolicyEngine via `ArcSwap` (zero downtime)
- If the gateway is unreachable, continues with cached policies

### 8. Audit Shipping

- Every tool call decision (`LlmToolCallAllowed` / `LlmToolCallBlocked`) is buffered locally
- **Every 5 seconds**: batch-shipped to `POST /api/v1/audit/ingest` on the gateway
- Events appear on the Dashboard in real-time
- If the gateway is unreachable, events are buffered until connectivity resumes

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `AGENTUM__GATEWAY_MODE` | `observe` | `observe` (log only) or `enforce` (log + block) |
| `AGENTUM__TRANSPARENT_PROXY_PORT` | `7073` | Transparent proxy listen port |
| `AGENTUM__AGENT_UID` | none | UID for iptables scoping |
| `AGENTUM__CGROUP_PATH` | auto-detected | cgroup v2 path for eBPF hooks |
| `AGENTUM__UPSTREAM_PROXY` | none | Corporate proxy URL for chaining |
| `AGENTUM__GATEWAY_API_URL` | none | Central gateway URL for policy sync |
| `AGENTUM__AGENT_JWT` | none | JWT for authenticating with gateway |
| `AGENTUM__AGENT_ID` | none | Agent UUID for per-agent policies |
| `AGENTUM__CERTS_DIR` | `./certs` | Directory for CA cert persistence |
| `AGENTUM__POLICIES_DIR` | `./policies/cedar` | Cedar policy files directory |

---

## Modes

### Standalone Mode

No gateway connection. Policies from local disk only. Audit logged locally.

```bash
sudo ./scripts/intercept.sh start
```

### Connected Mode

Syncs policies from gateway. Ships audit to dashboard.

```bash
export AGENTUM__GATEWAY_API_URL=http://localhost:7071
export AGENTUM__AGENT_JWT=<jwt>
export AGENTUM__AGENT_ID=<uuid>
sudo ./scripts/intercept.sh start
```

---

## Bypass Prevention

| Layer | Mechanism | What it prevents |
|-------|-----------|-----------------|
| iptables REDIRECT | Kernel-level TCP redirect | Agent ignoring HTTPS_PROXY |
| ip6tables REDIRECT | Same for IPv6 | IPv6 bypass via AAAA records |
| UDP:443 DROP | Block QUIC | HTTP/3 bypass |
| Separate UID | Gateway runs as `agentum` user | Infinite redirect loop |
| PR_SET_DUMPABLE=0 | Anti-ptrace | Agent reading proxy memory |
| PR_SET_NO_NEW_PRIVS=1 | Anti-escalation | Privilege escalation |
| Orphaned rule cleanup | Startup check | DoS after crash |

---

## Corporate DLP Compatibility

- **OS trust store**: `rustls-native-certs` loads Zscaler/Netskope/Palo Alto CA certs
- **Proxy chaining**: `AGENTUM__UPSTREAM_PROXY` tunnels through corporate proxy via HTTP CONNECT
- **Works with**: Zscaler ZIA, Netskope, Palo Alto Prisma, Blue Coat, Microsoft Purview, Cisco Umbrella

---

## Audit Events

| Event Type | When | Fields |
|-----------|------|--------|
| `LlmToolCallAllowed` | Tool call passed both gates | tool, provider, mode |
| `LlmToolCallBlocked` | Tool call stripped from response | tool, provider, reason, mode |
| `LlmRequestScanned` | Request PII scan completed | model, tools_requested |
| `PolicyAllow` | Transparent proxy observed connection | host, upstream, peer |

---

## Metrics

| Metric | Type | Labels |
|--------|------|--------|
| `agentum_llm_filter_tool_calls_total` | counter | `provider`, `outcome` |
| `agentum_audit_events_ingested_total` | counter | `event_type`, `outcome` |

---

## Testing

```bash
# Full workspace (503 tests)
cargo test --workspace --exclude agentum-ebpf

# LLM filter only (86 tests: 66 unit + 20 E2E)
cargo test -p agentum-llm-filter --lib --test e2e

# Gateway (92 tests)
cargo test -p agentum-gateway --lib

# Specific modules
cargo test -p agentum-llm-filter --lib -- provider     # 28 tests
cargo test -p agentum-llm-filter --lib -- evaluator     # 11 tests
cargo test -p agentum-llm-filter --lib -- rewriter      # 6 tests
cargo test -p agentum-llm-filter --lib -- sse            # 11 tests
cargo test -p agentum-gateway --lib -- net_enforce       # 5 tests
cargo test -p agentum-gateway --lib -- policy_sync       # 3 tests
cargo test -p agentum-gateway --lib -- sni               # 6 tests
```

---

## Files

| File | Purpose |
|------|---------|
| `crates/agentum-llm-filter/src/provider.rs` | LLM detection + request validation |
| `crates/agentum-llm-filter/src/response.rs` | Tool call parsing (all formats) |
| `crates/agentum-llm-filter/src/evaluator.rs` | Two-gate policy evaluation |
| `crates/agentum-llm-filter/src/rewriter.rs` | Response rewriting |
| `crates/agentum-llm-filter/src/sse.rs` | SSE streaming filter |
| `crates/agentum-gateway/src/proxy.rs` | Transparent + CONNECT proxy |
| `crates/agentum-gateway/src/net_enforce.rs` | iptables + self-protection |
| `crates/agentum-gateway/src/policy_sync.rs` | Policy pull + audit push |
| `crates/agentum-gateway/src/ebpf_cache.rs` | eBPF program loader |
| `crates/agentum-ebpf/src/main.rs` | Kernel: connect4 + connect6 hooks |
| `scripts/intercept.sh` | One-command start/stop |
