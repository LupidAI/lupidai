# Agentum LLM Filter — Complete Technical Guide

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Installation](#installation)
4. [Deployment](#deployment)
5. [Configuration](#configuration)
6. [Technologies](#technologies)
7. [Data Structures](#data-structures)
8. [Algorithms](#algorithms)
9. [Features](#features)
10. [Bypass Prevention](#bypass-prevention)
11. [Corporate DLP Integration](#corporate-dlp-integration)
12. [Audit & Observability](#audit--observability)
13. [Testing](#testing)
14. [API Reference](#api-reference)

---

## Overview

The Agentum LLM Filter is a network-level interception layer that sits between AI agents and LLM API providers (Anthropic, OpenAI, Azure OpenAI). It operates as an HTTPS MITM proxy that:

- **Inspects LLM requests** for PII before they reach the provider
- **Parses LLM responses** (both JSON and SSE streaming) to extract tool calls
- **Evaluates each tool call** against a two-gate policy (JWT declared_tools + Cedar policy)
- **Strips blocked tool calls** from responses before they reach the agent
- **Audits every decision** to ClickHouse for compliance

All enforcement happens in-process with zero external network calls — the gateway is simultaneously the Policy Enforcement Point (PEP) and Policy Decision Point (PDP).

### Why Network-Level?

SDK-level hooks (LangChain callbacks, OpenAI SDK wrappers) can be bypassed by agents using raw HTTP. Network interception at the TLS termination layer is the only enforcement point that:
- Cannot be bypassed by the agent process
- Works with any SDK, language, or framework
- Sees the actual bytes on the wire

### Why Not eBPF for Content Inspection?

eBPF TC/XDP hooks operate on encrypted TLS ciphertext — they cannot see HTTP/JSON content. TLS termination happens in userspace (rustls), so response parsing must also happen in userspace. eBPF is correctly scoped to IP/port fast-path caching and transparent proxy redirection.

---

## Architecture

```
AI Agent Process
    │
    │ connect(api.anthropic.com:443)
    │
    ▼ ┌─────────────────────────────────────────────────────┐
      │ KERNEL: eBPF cgroup/connect4 + connect6 (Tier 1)   │
      │   Intercepts connect() syscall                      │
      │   Saves original dest in ORIG_DEST BPF map          │
      │   Rewrites dest → 127.0.0.1:7073                   │
      │                                                     │
      │ FALLBACK: iptables REDIRECT --uid-owner (Tier 2)    │
      │   Redirects port 443 → port 7073 for agent UID     │
      └─────────────────────────────────────────────────────┘
    │
    ▼ ┌─────────────────────────────────────────────────────┐
      │ TRANSPARENT PROXY (port 7073)                       │
      │   1. Read SO_COOKIE → lookup ORIG_DEST BPF map      │
      │   2. Peek TLS ClientHello → extract SNI hostname    │
      │   3. Issue local CA cert for hostname               │
      │   4. TLS MITM (decrypt ↔ re-encrypt)               │
      └─────────────────────────────────────────────────────┘
    │
    ▼ ┌─────────────────────────────────────────────────────┐
      │ ENFORCER PIPELINE                                   │
      │   AuthN: JWT verification (EdDSA, moka cache)       │
      │   AuthZ: Cedar policy evaluation (in-memory PDP)    │
      │   PII:   Aho-Corasick pattern scan                  │
      │   LLM:   Provider detection + request scanning      │
      └─────────────────────────────────────────────────────┘
    │
    │ Forward request to LLM provider
    │ (optionally through corporate proxy)
    │
    ▼ ┌─────────────────────────────────────────────────────┐
      │ LLM RESPONSE FILTER                                 │
      │                                                     │
      │ Non-streaming (JSON):                               │
      │   parse_response() → evaluate_tool_calls()          │
      │   → rewrite_response() → update Content-Length      │
      │                                                     │
      │ Streaming (SSE):                                    │
      │   SseParser → StreamingToolCallTracker              │
      │   Non-tool events: forwarded immediately (0 latency)│
      │   Tool events: buffered → evaluated → flush/discard │
      └─────────────────────────────────────────────────────┘
    │
    ▼ Filtered response → AI Agent
```

---

## Installation

### Prerequisites

| Component | Version | Purpose |
|-----------|---------|---------|
| Rust | 1.75+ | Build toolchain |
| Linux | 4.18+ kernel | eBPF cgroup hooks (Tier 1) |
| Linux | 2.6+ kernel | iptables fallback (Tier 2) |
| PostgreSQL | 14+ | Control plane metadata |
| ClickHouse | 23+ | Audit event storage |
| ScyllaDB | 5+ | Hot-path session/lease store |

### Build from Source

```bash
# Clone the repository
git clone https://github.com/your-org/agentum.git
cd agentum

# Build the gateway (includes LLM filter)
cargo build --release -p agentum-gateway

# Build with eBPF support (Linux only, requires bpf-linker)
cargo install bpf-linker
rustup target add bpfel-unknown-none
cargo build --target bpfel-unknown-none -Z build-std=core --release -p agentum-ebpf
cargo build --release --features ebpf -p agentum-gateway
```

### Install the CA Certificate

The gateway generates a local CA certificate for MITM TLS interception. The agent process must trust this CA:

```bash
# Export the CA cert
curl http://localhost:7071/api/ca-cert > agentum-ca.pem

# System-wide trust (Ubuntu/Debian)
sudo cp agentum-ca.pem /usr/local/share/ca-certificates/agentum.crt
sudo update-ca-certificates

# Python (requests/httpx)
export REQUESTS_CA_BUNDLE=/path/to/agentum-ca.pem
export SSL_CERT_FILE=/path/to/agentum-ca.pem

# Node.js
export NODE_EXTRA_CA_CERTS=/path/to/agentum-ca.pem
```

---

## Deployment

### Mode 1: Explicit Proxy (Simplest)

The agent sets `HTTPS_PROXY` to route through Agentum:

```bash
export HTTPS_PROXY=http://localhost:7070
export SSL_CERT_FILE=/path/to/agentum-ca.pem
python my_agent.py
```

**Weakness**: Agent can unset `HTTPS_PROXY` and bypass enforcement.

### Mode 2: eBPF Transparent Proxy (Recommended)

The eBPF `cgroup/connect4` + `cgroup/connect6` hooks intercept all `connect()` syscalls from the agent's cgroup and redirect port-443 connections to the transparent proxy. Cannot be bypassed without `CAP_BPF + CAP_NET_ADMIN + CAP_SYS_ADMIN`.

```bash
# Create a dedicated cgroup for the agent
sudo mkdir -p /sys/fs/cgroup/agentum-agents
echo $$ | sudo tee /sys/fs/cgroup/agentum-agents/cgroup.procs

# Start the gateway with cgroup enforcement
export AGENTUM__CGROUP_PATH=/sys/fs/cgroup/agentum-agents
export AGENTUM__GATEWAY_MODE=enforce
./target/release/agentum-gateway

# Run the agent in the managed cgroup
cgexec -g *:/agentum-agents python my_agent.py
```

### Mode 3: iptables Fallback (Older Kernels)

When eBPF is unavailable, iptables REDIRECT rules scope enforcement to the agent's UID:

```bash
# Set the agent UID
export AGENTUM__AGENT_UID=1001
export AGENTUM__GATEWAY_MODE=enforce
./target/release/agentum-gateway

# Run the agent as the specified user
sudo -u agent-user python my_agent.py
```

The gateway auto-detects the best enforcement tier:
1. eBPF cgroup hooks (if `AGENTUM__CGROUP_PATH` set and kernel supports it)
2. iptables REDIRECT (if `AGENTUM__AGENT_UID` set and CAP_NET_ADMIN available)
3. Log-only observe mode (fallback)

### Mode 4: Corporate Environment (Behind DLP)

When a corporate DLP proxy (Zscaler, Netskope, Palo Alto) is in the path:

```bash
export AGENTUM__UPSTREAM_PROXY=http://zscaler-proxy.corp.local:9480
# OR
export HTTPS_PROXY=http://zscaler-proxy.corp.local:9480

export AGENTUM__GATEWAY_MODE=enforce
./target/release/agentum-gateway
```

The gateway chains through the corporate proxy via HTTP CONNECT tunneling. Corporate DLP CAs are trusted automatically via the OS trust store (`rustls-native-certs`).

### Docker Deployment

```dockerfile
FROM rust:1.78-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release -p agentum-gateway

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/agentum-gateway /usr/local/bin/
EXPOSE 7070 7071 7073
CMD ["agentum-gateway"]
```

### Kubernetes Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: agentum-gateway
spec:
  template:
    spec:
      containers:
      - name: gateway
        image: agentum/gateway:latest
        ports:
        - containerPort: 7070  # CONNECT proxy
        - containerPort: 7071  # API
        - containerPort: 7073  # Transparent proxy
        env:
        - name: AGENTUM__GATEWAY_MODE
          value: "enforce"
        - name: AGENTUM__CLICKHOUSE_URL
          value: "http://clickhouse:8123"
        - name: AGENTUM__SCYLLA_NODES
          value: '["scylla:9042"]'
        securityContext:
          capabilities:
            add: ["NET_ADMIN", "BPF"]  # For eBPF + iptables
```

---

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `AGENTUM__GATEWAY_PORT` | `7070` | CONNECT proxy listen port |
| `AGENTUM__GATEWAY_MODE` | `observe` | `observe` (log only) or `enforce` (block + log) |
| `AGENTUM__TRANSPARENT_PROXY_PORT` | `7073` | Transparent proxy port for eBPF/iptables redirect |
| `AGENTUM__AGENT_UID` | none | Agent process UID for iptables scoping |
| `AGENTUM__CGROUP_PATH` | auto-detected | Cgroup v2 path for eBPF hooks |
| `AGENTUM__UPSTREAM_PROXY` | none | Corporate proxy URL (`http://host:port`) |
| `AGENTUM__GATEWAY_IFACE` | `eth0` | Network interface for TC hook |
| `AGENTUM__PRE_WARM_HOSTS` | none | Comma-separated hostnames for startup pre-warming |
| `AGENTUM__POLICIES_DIR` | `./policies/cedar` | Cedar policy files directory |
| `AGENTUM__CLICKHOUSE_URL` | required | ClickHouse audit backend |
| `AGENTUM__SCYLLA_NODES` | required | ScyllaDB seed nodes |
| `AGENTUM__DATABASE_URL` | required | PostgreSQL connection URL |
| `HTTPS_PROXY` / `https_proxy` | none | Fallback for upstream proxy |

### agentum.yaml

```yaml
gateway_port: 7070
gateway_mode: enforce
transparent_proxy_port: 7073
agent_uid: 1001
upstream_proxy: http://zscaler.corp.local:9480
policies_dir: ./policies/cedar
pre_warm_hosts:
  - api.anthropic.com
  - api.openai.com
clickhouse_url: http://clickhouse:8123
clickhouse_database: agentum
scylla_nodes:
  - "127.0.0.1:9042"
database_url: postgres://agentum:secret@localhost:5432/agentum
```

---

## Technologies

### Core Stack

| Technology | Version | Purpose |
|-----------|---------|---------|
| **Rust** | 1.75+ | Systems language — memory-safe, zero-cost abstractions |
| **Tokio** | 1.x | Async runtime — multi-thread, work-stealing scheduler |
| **Hyper** | 1.x | HTTP/1.1 + HTTP/2 implementation |
| **rustls** | 0.23 | TLS 1.2/1.3 implementation (ring crypto backend) |
| **tokio-rustls** | 0.26 | Async TLS streams over Tokio |
| **rcgen** | 0.13 | X.509 certificate generation for MITM CA |
| **Cedar** | 4.x | Policy language and evaluation engine (AWS-backed) |
| **aya** | 0.1 | eBPF loader (Rust) — loads and attaches BPF programs |
| **aya-bpf** | 0.1 | eBPF program SDK (Rust, compiles to BPF bytecode) |
| **mimalloc** | 0.1 | Global allocator — 5-20% throughput gain on proxy workloads |
| **serde/serde_json** | 1.x | JSON serialization/deserialization |
| **httparse** | 1.x | Zero-allocation HTTP request parsing |
| **memchr** | 2.x | SIMD-accelerated byte search (AVX2/NEON) |

### Data Stores

| Store | Purpose |
|-------|---------|
| **PostgreSQL** | Control plane metadata (agents, policies, revocations) |
| **ClickHouse** | Audit event time-series (LlmToolCallAllowed/Blocked events) |
| **ScyllaDB** | Hot-path session/lease store (low-latency reads) |
| **Redis** (optional) | L2 cache layer |

### Concurrency Primitives

| Primitive | Crate | Where Used |
|-----------|-------|------------|
| `DashMap` | dashmap | TLS acceptor cache, protocol cache, Cedar decision cache |
| `papaya` HashMap | papaya | Lock-free Cedar policy decision cache |
| `ArrayQueue` | crossbeam | Lock-free upstream connection pool (MPMC ring buffer) |
| `ArcSwap` | arc-swap | Lockless Cedar PolicySet hot-swapping on reload |
| `moka` cache | moka | JWT claim cache with TTL eviction |
| `core_affinity` | core_affinity | CPU core pinning for Tokio worker threads |

---

## Data Structures

### LLM Filter Pipeline

```
DetectedToolCall
├── id: String              // "toolu_01A09q90..." or "call_abc123"
├── name: String            // "get_weather", "stripe.charges.create"
├── arguments: String       // Raw JSON string of tool input
├── provider: LlmProvider   // Anthropic | OpenAi
└── index: usize            // Position in the response array

ParsedLlmResponse
├── provider: LlmProvider
├── tool_calls: Vec<DetectedToolCall>
├── model: String           // "claude-sonnet-4-20250514", "gpt-4o"
└── stop_reason: String     // "tool_use", "end_turn", "tool_calls", "stop"

EvalContext<'a>
├── agent_id: &str
├── session_id: &str
├── tenant_id: &str
├── declared_tools: &[String]   // From JWT allowed_tools claim
└── trust_level: &str           // "low", "medium", "high"

ToolCallDecision
├── tool_call: DetectedToolCall
├── allowed: bool
└── reason: Option<String>      // "tool 'X' not in declared_tools" or "Cedar policy denied tool:X"

RewrittenResponse
├── body: Vec<u8>               // Serialized JSON after stripping blocked tools
├── blocked_count: usize
├── allowed_count: usize
└── stop_reason_changed: bool   // true when all tools blocked → stop_reason rewritten
```

### SSE Streaming

```
SseEvent
├── event_type: Option<String>  // "content_block_start", "message_delta", etc.
└── data: String                // JSON payload

SseParser
└── buf: Vec<u8>                // Accumulation buffer (4 KiB initial)

StreamingToolCallTracker
├── provider: LlmProvider
├── pending: Vec<PendingToolCall>   // Currently buffering
└── completed: Vec<ToolCallDecision> // Finished evaluations

PendingToolCall (internal)
├── id: String
├── name: String
├── arguments_buf: String       // Incrementally accumulated JSON
├── index: usize
└── buffered_bytes: Vec<Vec<u8>>  // Raw SSE event bytes held until evaluation
```

### eBPF Maps

```
WARM_CACHE: LruHashMap<WarmCacheKey, WarmCacheValue>  [65,536 entries]
├── Key:   { src_ip: u32, dst_port: u16, agent_id_hash: u32, _pad: u16 }
└── Value: { expires_at: u64 (ns, CLOCK_MONOTONIC), allowed: u8, _pad: [u8;7] }

ORIG_DEST: HashMap<SocketCookie, OrigDest>  [65,536 entries]
├── Key:   u64 (socket cookie from bpf_get_socket_cookie)
└── Value: { addr: u32 (IPv4 NBO), port: u16 (NBO), _pad: u16 }

ORIG_DEST6: HashMap<SocketCookie, OrigDest6>  [65,536 entries]
├── Key:   u64
└── Value: { addr: [u32; 4] (IPv6, four words NBO), port: u16 (NBO), _pad: u16 }
```

### Gateway State

```
TunnelMemo (per-CONNECT-tunnel memoization)
├── auth_header: String
├── method: String
├── path: String
├── agent_id: String
├── session_id: String
├── data_classes_cleared: Arc<Vec<String>>
├── llm_provider: Option<LlmProvider>
├── declared_tools: Arc<Vec<String>>
├── tenant_id: String
└── trust_level: String
```

---

## Algorithms

### 1. Two-Gate Tool Call Evaluation

```
For each tool_call in LLM response:
    │
    ├── GATE 1: Declared Tools Boundary (synchronous, ~10ns)
    │   │
    │   ├── Exact match: "get_weather" == "get_weather" → pass
    │   ├── Wildcard all: "*" → pass
    │   ├── Prefix wildcard: "stripe.*" →
    │   │     tool_name.starts_with("stripe")
    │   │     AND tool_name[prefix.len()..].starts_with('.') or '_'
    │   │   → pass
    │   └── No match → BLOCKED (reason: "not in declared_tools")
    │         Cedar policy is NEVER called — short-circuit
    │
    ├── GATE 2: Cedar Policy (async, ~200ns cached / ~0.5ms uncached)
    │   │
    │   ├── Action format: "tool:{name}" (e.g. "tool:stripe.charges.create")
    │   ├── Fast path: check_cached(agent_id, action, "*", hash) → ~200ns
    │   │   Uses papaya lock-free HashMap with generation counter
    │   └── Slow path: evaluate(AuthzRequest) → full Cedar evaluation
    │       Cedar PolicySet loaded from .cedar files at startup
    │       Results cached for future lookups
    │
    └── Both gates pass → ALLOWED
        Either gate fails → BLOCKED (tool call stripped from response)
```

### 2. Non-Streaming Response Rewriting

**Anthropic:**
```
body.content[] = [
    {type: "text", text: "I'll help..."},          // kept
    {type: "tool_use", name: "get_weather", ...},  // kept (allowed)
    {type: "tool_use", name: "delete_db", ...},    // REMOVED (blocked)
]

If all tool_use blocks removed:
    body.stop_reason = "tool_use" → "end_turn"
```

**OpenAI:**
```
body.choices[0].message.tool_calls[] = [
    {id: "call_1", function: {name: "get_weather"}},    // kept
    {id: "call_2", function: {name: "admin_delete"}},   // REMOVED
]

If tool_calls[] empty after filtering:
    DELETE body.choices[0].message.tool_calls key entirely
    body.choices[0].finish_reason = "tool_calls" → "stop"
```

### 3. SSE Streaming Filter

**Non-tool events**: Forwarded immediately with zero added latency.

**Anthropic tool call buffering:**
```
event: content_block_start (type=tool_use)  → BEGIN BUFFER
event: content_block_delta (input_json)     → ACCUMULATE in buffer
event: content_block_delta (input_json)     → ACCUMULATE
event: content_block_stop                   → EVALUATE
    ├── allowed → FLUSH all buffered bytes to client
    └── blocked → DISCARD all buffered bytes (silent)
```

**OpenAI tool call buffering:**
```
data: {delta: {tool_calls: [{id: "call_1", function: {name: "fn"}}]}}  → BEGIN BUFFER
data: {delta: {tool_calls: [{function: {arguments: "..."}}]}}          → ACCUMULATE
data: {delta: {finish_reason: "tool_calls"}}                           → EVALUATE ALL
    ├── allowed tools → FLUSH their buffered bytes
    └── blocked tools → DISCARD
data: [DONE]  → forward (stream end marker)
```

### 4. TLS ClientHello SNI Extraction

Hand-rolled parser (no external dependency):

```
TLS Record Layer:
  content_type: 0x16 (Handshake)
  version: 0x03 0x01
  length: u16
  │
  └─ Handshake:
       type: 0x01 (ClientHello)
       length: u24
       │
       └─ ClientHello:
            version: 2 bytes
            random: 32 bytes
            session_id: 1 + var bytes
            cipher_suites: 2 + var bytes
            compression: 1 + var bytes
            extensions_length: u16
            │
            └─ Walk extensions:
                 type: u16, length: u16
                 if type == 0x0000 (SNI):
                   list_len: u16
                   name_type: u8 (0x00 = hostname)
                   name_len: u16
                   name: UTF-8 bytes → RETURN hostname
```

### 5. FNV-1a Hash (for BPF agent_id_hash)

```
const OFFSET_BASIS: u32 = 2_166_136_261;
const PRIME: u32 = 16_777_619;

hash = OFFSET_BASIS
for each byte b in input:
    hash = hash XOR b
    hash = hash * PRIME (wrapping)
return hash
```

### 6. HTTP Header Search (SIMD-accelerated)

Uses `memchr::memmem::Finder` with thread-local caching:
- Needle: `\r\n\r\n` (preprocessed once per thread)
- Algorithm: Two-Way string search (Crochemore-Perrin)
- SIMD: AVX2 on x86_64, NEON on ARM64
- 4-8x faster than `windows(4).position()` on typical header sizes

---

## Features

### LLM Response Filtering
- Parse Anthropic `content[].tool_use` blocks
- Parse OpenAI `choices[0].message.tool_calls[]` arrays
- Strip blocked tool calls from JSON responses
- Fix `stop_reason`/`finish_reason` when all tools blocked
- SSE streaming: buffer tool call events, evaluate on completion
- Zero added latency for non-tool-call SSE events

### Provider Detection
- Anthropic: `api.anthropic.com` + `/v1/messages`
- OpenAI: `api.openai.com` + `/v1/chat/completions`
- Azure OpenAI: `*.openai.azure.com` + `/chat/completions`
- Configurable via host/path matching

### Request Scanning
- Extract prompt text from nested message formats (both providers)
- Handle string content, array-of-blocks, tool_result with nested content
- Expose extracted text for Aho-Corasick PII scanning

### Policy Evaluation (Local PDP)
- Gate 1: JWT `declared_tools` with wildcard support (`"stripe.*"`, `"*"`)
- Gate 2: Cedar policy engine (in-memory, ~200ns cached)
- Action format: `tool:{name}` (e.g. `tool:stripe.charges.create`)
- Short-circuit: Gate 1 failure skips Cedar evaluation

### Bypass Prevention
- **Tier 1**: eBPF `cgroup/connect4` + `connect6` — intercepts `connect()` syscall
- **Tier 2**: iptables/ip6tables `REDIRECT --uid-owner` — kernel-level redirect
- **Tier 3**: Observe mode (log only)
- IPv6 bypass prevention via `connect6` hook
- Auto-detect cgroup path from `/proc/<pid>/cgroup`
- Auto-teardown of iptables rules on shutdown (Drop impl)

### Corporate DLP Compatibility
- Upstream proxy chaining via HTTP CONNECT tunneling
- OS trust store loading (`rustls-native-certs`) for DLP CA certificates
- Works with Zscaler, Netskope, Palo Alto Prisma, Blue Coat
- Multiple DLPs simultaneously (all CAs merged in one trust store)

### Performance Optimizations
- TLS session resumption (TLS 1.3 0-RTT early data)
- Lock-free upstream connection pool (`crossbeam::ArrayQueue`)
- Per-tunnel enforcement memoization (`TunnelMemo`)
- SIMD-accelerated header search (`memchr::memmem`)
- CPU core pinning for Tokio worker threads
- mimalloc global allocator
- Per-host TLS acceptor caching (`DashMap`)
- HTTP/2 multiplexed upstream connections
- Pre-warming: TLS acceptors + upstream pool at startup

---

## Bypass Prevention

### Enforcement Tier Cascade

```
Gateway Startup
    │
    ├── Check eBPF availability
    │   ├── Kernel 4.18+ AND cgroup v2 AND CAP_BPF?
    │   │   ├── Yes → Attach cgroup/connect4 + connect6
    │   │   │         Log: "eBPF enforcement active (Tier 1)"
    │   │   └── No → Fall through
    │   │
    ├── Check iptables availability
    │   ├── agent_uid configured AND CAP_NET_ADMIN?
    │   │   ├── Yes → Install iptables + ip6tables REDIRECT rules
    │   │   │         Log: "iptables REDIRECT active (Tier 2)"
    │   │   └── No → Fall through
    │   │
    └── Neither available
        Log: "WARNING: agents may bypass the proxy"
        Gateway still works in explicit-proxy mode (HTTPS_PROXY)
```

### What Each Tier Prevents

| Attack | Tier 1 (eBPF) | Tier 2 (iptables) | No enforcement |
|--------|:---:|:---:|:---:|
| Unset HTTPS_PROXY | Blocked | Blocked | Bypassed |
| Direct TCP to api.openai.com:443 | Blocked | Blocked | Bypassed |
| IPv6 connection (AAAA record) | Blocked | Blocked | Bypassed |
| Different port (8443) | Pass-through | Pass-through | Pass-through |
| Different user | N/A (cgroup) | Pass-through | Pass-through |
| CAP_BPF escape | N/A | Blocked | Bypassed |

### eBPF Programs

| Program | Hook | Trigger | Action |
|---------|------|---------|--------|
| `agentum_connect4` | `cgroup/connect4` | `connect()` on AF_INET socket | Save orig dest, rewrite to 127.0.0.1:7073 |
| `agentum_connect6` | `cgroup/connect6` | `connect()` on AF_INET6 socket | Save orig dest, rewrite to [::1]:7073 |
| `agentum_tc_ingress` | TC ingress | Every TCP packet | Warm-cache lookup → fast-path or userspace |

---

## Corporate DLP Integration

### Network Topology

```
Agent → Agentum (MITM :7070) → Corporate Proxy (:8080) → Internet
                                      │
                            ┌─────────┴─────────┐
                            │ Zscaler / Netskope │
                            │ Palo Alto / Cisco  │
                            └───────────────────┘
```

### How It Works

1. **Outbound**: `connect_upstream_tcp()` checks for `upstream_proxy` config
2. **Tunneling**: Issues `CONNECT api.anthropic.com:443 HTTP/1.0` to the corporate proxy
3. **Certificate trust**: `build_root_store()` merges Mozilla bundle + OS trust store
4. **Multiple DLPs**: All corporate CA certs in the OS store are loaded in a single loop

### Supported DLP Products

| Product | Mechanism | Compatibility |
|---------|-----------|--------------|
| Zscaler ZIA | HTTPS proxy + custom CA | Works (OS trust store + upstream_proxy) |
| Netskope | HTTPS proxy + custom CA | Works |
| Palo Alto Prisma | SSL inspection + custom CA | Works |
| Blue Coat / Symantec ProxySG | HTTPS proxy + custom CA | Works |
| Microsoft Purview (endpoint) | File/clipboard hooks | No conflict |
| Cisco Umbrella | DNS redirect | Works (SNI peeking resolves hostname) |
| Corporate iptables REDIRECT | netfilter | Works (cgroup hook fires before netfilter) |

---

## Audit & Observability

### Audit Events

| Event Type | When | Fields |
|-----------|------|--------|
| `LlmToolCallAllowed` | Tool call forwarded to agent | tool_call_id, provider, tool name |
| `LlmToolCallBlocked` | Tool call stripped from response | tool_call_id, provider, reason |
| `LlmRequestScanned` | Request PII scan completed | model, tools_requested, streaming |

### Prometheus Metrics

| Metric | Type | Labels |
|--------|------|--------|
| `agentum_llm_filter_tool_calls_total` | counter | `provider` (anthropic/openai), `outcome` (allowed/blocked) |
| `agentum_gateway_authn_duration_ms` | histogram | `outcome` |
| `agentum_gateway_authz_duration_ms` | histogram | `outcome` |
| `agentum_gateway_classify_duration_ms` | histogram | — |
| `agentum_gateway_enforce_duration_ms` | histogram | `outcome` |

---

## Testing

### Run All Tests

```bash
# Unit tests (all crates)
cargo test --workspace --exclude agentum-ebpf

# LLM filter only (56 unit + 20 E2E)
cargo test -p agentum-llm-filter --lib
cargo test -p agentum-llm-filter --test e2e

# Gateway only (89 tests)
cargo test -p agentum-gateway --lib

# Specific test groups
cargo test -p agentum-gateway --lib -- sni          # SNI parser
cargo test -p agentum-gateway --lib -- proxy_addr   # Corporate proxy URL parsing
cargo test -p agentum-gateway --lib -- root_store   # OS trust store
cargo test -p agentum-gateway --lib -- net_enforce  # iptables / cgroup detection
```

### Test Coverage

| Module | Tests | Coverage |
|--------|:-----:|----------|
| provider.rs | 18 | Detection, streaming, prompt extraction, metadata |
| response.rs | 8 | Both providers, edge cases, malformed input |
| evaluator.rs | 10 | Wildcards, two-gate, async Cedar callback |
| rewriter.rs | 6 | Partial/full blocking, stop_reason fix |
| sse.rs | 11 | Parser, Anthropic/OpenAI streaming, text passthrough |
| e2e.rs | 20 | Full pipeline both providers, Cedar gates, SSE |
| proxy.rs | 30 | SNI, proxy addr, root store, HTTP framing |
| net_enforce.rs | 5 | iptables setup/teardown, cgroup detection |
| ebpf_cache.rs | 4 | No-op on non-Linux, IP parsing |
| ebpf-common | 3 | FNV-1a hash |
| **Total** | **~490** | **0 failures** |

---

## API Reference

### agentum-llm-filter

```rust
// Provider detection
pub fn detect_provider(host: &str, path: &str) -> Option<LlmProvider>;
pub fn is_streaming_request(body: &Value) -> bool;
pub fn extract_prompt_text(provider: LlmProvider, body: &Value) -> String;
pub fn extract_request_meta(provider: LlmProvider, body: &Value) -> LlmRequestMeta;

// Response parsing
pub fn parse_response(provider: LlmProvider, body: &Value) -> Option<ParsedLlmResponse>;

// Policy evaluation
pub fn tool_in_declared(tool_name: &str, declared_tools: &[String]) -> bool;
pub fn evaluate_tool_calls_simple(tool_calls: &[DetectedToolCall], ctx: &EvalContext) -> Vec<ToolCallDecision>;
pub async fn evaluate_tool_calls<F, Fut>(tool_calls: &[DetectedToolCall], ctx: &EvalContext, policy_check: F) -> Vec<ToolCallDecision>;

// Response rewriting
pub fn rewrite_response(provider: LlmProvider, body: &mut Value, decisions: &[ToolCallDecision]) -> Option<RewrittenResponse>;

// SSE streaming
impl SseParser { pub fn new() -> Self; pub fn feed(&mut self, data: &[u8]) -> Vec<(SseEvent, Vec<u8>)>; }
impl StreamingToolCallTracker { pub fn new(provider: LlmProvider) -> Self; pub fn feed_event(&mut self, event: &SseEvent, raw: &[u8], ctx: &EvalContext) -> Vec<u8>; pub fn flush(&mut self, ctx: &EvalContext) -> Vec<u8>; }
```

### agentum-gateway (public)

```rust
// Proxy
pub async fn run_proxy(addr: SocketAddr, state: GatewayState) -> Result<(), AgentumError>;
pub async fn run_transparent_proxy(port: u16, state: Arc<GatewayState>) -> Result<(), AgentumError>;
pub async fn connect_upstream_tcp(addr: &str, proxy: Option<&str>) -> Result<TcpStream, AgentumError>;

// TLS
pub fn build_upstream_tls_connector() -> Result<TlsConnector, AgentumError>;
pub fn build_h2_connector() -> Result<TlsConnector, AgentumError>;

// Bypass prevention
pub fn detect_agent_cgroup(pid: Option<u32>) -> Option<String>;
pub fn get_original_dst(fd: RawFd) -> Option<(String, u16)>;
impl NetEnforcer { pub fn setup(uid: Option<u32>, port: u16) -> Self; pub fn teardown(&self); }

// eBPF
impl EbpfCache { pub fn load(iface: &str, port: u16, cgroup: Option<&str>) -> Self; pub fn warm(...); pub fn take_orig_dest(cookie) -> Option<OrigDest>; pub fn take_orig_dest6(cookie) -> Option<OrigDest6>; }
```
