# HTTPS Gateway

The HTTPS Gateway (`:7070`) is a **MITM (Man-in-the-Middle) TLS proxy** that intercepts all AI agent HTTP traffic and enforces authentication, authorization, data classification, and audit logging on every request.

> **Where the gateway runs.** In a central Agentum deployment the gateway is
> the control-plane MITM that all SDK-routed agent traffic flows through. In an
> *endpoint* deployment (developer laptop, CI runner) the gateway also runs
> locally — listening on `127.0.0.1:7073` (the transparent-proxy port) and
> intercepting traffic redirected to it by `scripts/intercept.sh` (eBPF cgroup
> hooks or iptables `OUTPUT REDIRECT`). The local gateway is supervised by the
> Shield daemon (`agentum-shield shield`) on Linux; see
> [`docs/deployment/endpoint-matrix.md`](../deployment/endpoint-matrix.md) for
> the per-OS story and ISS-039 for the macOS/Windows roadmap.

---

## What It Does

AI agents are configured to route their HTTP traffic through the gateway. The gateway:

1. **Intercepts TLS:** Terminates TLS from the agent and creates a new TLS connection to the upstream
2. **Authenticates:** Verifies the agent's JWT session token
3. **Authorizes:** Evaluates Cedar policy for `(agent, action, resource)`
4. **Classifies:** Scans request/response for PII/PHI patterns
5. **Audits:** Logs every decision asynchronously
6. **Forwards or Blocks:** Routes allowed traffic upstream; returns 403 for denied

---

## Architecture

```
AI Agent
    │  CONNECT api.openai.com:443  (HTTPS)
    ▼
HTTPS Gateway :7070
    │
    ├─ TLS Termination (rustls)
    │    └─ Generate cert for api.openai.com on-the-fly (rcgen)
    │
    ├─ HTTP Parsing (httparse + memchr/SIMD)
    │    └─ Single-pass: extract method, path, Authorization header
    │
    ├─ Tunnel Memoization (TunnelMemo)
    │    └─ Hash (agent_id, method, path) → skip auth/authz if cached
    │
    ├─ Authentication (agentum-authn)
    │    ├─ JWT verify (Ed25519 or HS256)
    │    └─ Revocation check (XOR8 bloom filter)
    │
    ├─ Authorization (agentum-authz → Cedar)
    │    ├─ Cache hit: papaya::HashMap lookup (~50ns)
    │    └─ Cache miss: Cedar evaluation (~<1ms)
    │
    ├─ Data Classification (Aho-Corasick)
    │    └─ Scan for SSN, credit card, email, API keys
    │
    ├─ Audit (agentum-audit → FlightRecorder)
    │    └─ Async channel push (zero latency impact)
    │
    └─ Forward / Deny
         ├─ Allow: UpstreamPool → upstream TLS connection
         └─ Deny: HTTP 403 with reason
```

---

## How to Configure Agents to Use the Gateway

### Python (requests)

```python
import requests

session = requests.Session()
session.proxies = {
    "http": "http://localhost:7070",
    "https": "http://localhost:7070",   # HTTP CONNECT proxy for HTTPS
}

# For development with self-signed CA:
session.verify = False  # OR: session.verify = "/path/to/local-ca.crt"

# Agent must provide JWT in every request
session.headers["Authorization"] = f"Bearer {agent_jwt}"

response = session.get("https://api.openai.com/v1/models")
```

### Python (LangChain)

```python
import os
os.environ["HTTPS_PROXY"] = "http://localhost:7070"
os.environ["HTTP_PROXY"] = "http://localhost:7070"

from langchain_openai import ChatOpenAI
llm = ChatOpenAI()  # Automatically uses proxy
```

### TypeScript / Node.js

```typescript
import axios from 'axios';
import { HttpsProxyAgent } from 'https-proxy-agent';

const proxyAgent = new HttpsProxyAgent('http://localhost:7070');

const response = await axios.get('https://api.openai.com/v1/models', {
    httpsAgent: proxyAgent,
    headers: { Authorization: `Bearer ${agentJwt}` }
});
```

### Rust (reqwest)

```rust
use reqwest::Proxy;

let client = reqwest::Client::builder()
    .proxy(Proxy::all("http://localhost:7070")?)
    .build()?;

let response = client
    .get("https://api.openai.com/v1/models")
    .header("Authorization", format!("Bearer {}", agent_jwt))
    .send()
    .await?;
```

---

## Performance Optimizations

The gateway is engineered for sub-millisecond overhead on the request path:

### 1. SIMD Header Parsing (`memchr`)

Uses SSE2/AVX2 instructions to find HTTP header boundaries:

```
Input: "GET /v1/models HTTP/1.1\r\nAuthorization: Bearer ...\r\n\r\n"
memchr scans for \r\n at 16 bytes/cycle (vs byte-by-byte: 1 byte/cycle)
```

Throughput: **27.3 million operations/second** (~20ns per 350-byte request header).

### 2. Single-Pass HTTP Parsing (`httparse`)

One parse extracts all needed fields (method, path, all headers). No second pass for individual header extraction.

Throughput: **8.4 million operations/second** (~102ns per request).

### 3. Tunnel Memoization

For repeated requests from the same agent to the same endpoint, skips JWT verification and Cedar evaluation entirely:

```rust
// TunnelMemo key: (agent_id, method, path)
// If hit AND same policy generation: return cached decision
```

Typical hit rate: >90% for agents making repeated API calls to the same endpoints.

### 4. Lock-Free Connection Pool (`UpstreamPool`)

Maintains up to **32 idle TCP connections per upstream host** using an `ArrayQueue` (lock-free MPMC). New connections are established asynchronously; idle connections are reused immediately.

### 5. Buffer Pool (`BufferPool`)

**256 reusable 64KiB and 128KiB buffers** for request/response bodies. Eliminates per-request allocations for typical-sized HTTP bodies.

Pool acquire (warm): **1.5M ops/s** (~639ns).

### 6. TCP Socket Optimizations

```rust
socket.set_nodelay(true)?;     // TCP_NODELAY: eliminate 40ms Nagle delay
socket.set_reuseport(true)?;   // SO_REUSEPORT: distribute across Tokio workers
```

### 7. Adaptive PII Scanning

After 1,000 consecutive clean responses from an agent, the scanner enters sampling mode: 1-in-1,000 requests are scanned. Resets to full scan if PII is detected.

This reduces CPU for "clean" agents from ~100µs/request to ~0.1µs/request.

### 8. eBPF Hooks (Linux Only)

Three eBPF programs for kernel-level enforcement:

| Program | Hook | Purpose |
|---|---|---|
| `agentum_tc_ingress` | TC ingress | Warm-cache fast-path for pre-approved flows |
| `agentum_connect4` | cgroup/connect4 | Redirect IPv4 port-443 to transparent proxy |
| `agentum_connect6` | cgroup/connect6 | Redirect IPv6 port-443 to transparent proxy |

**Impact:** Zero DLP/EDR conflict (fires before iptables), per-cgroup scoping.

### 9. LLM Tool Call Filter

The gateway detects LLM API requests by path (`/v1/messages`, `/v1/chat/completions`, `/v1/responses`), parses tool calls from responses, evaluates each against Cedar policy + declared_tools, and strips blocked ones. See [LLM Tool Call Filter](llm-filter.md) for full details.

---

## TLS Interception

### How It Works

1. Agent sends `CONNECT api.openai.com:443 HTTP/1.1` to gateway
2. Gateway responds `200 Connection Established`
3. Agent begins TLS handshake — but with the gateway, not the real server
4. Gateway generates a certificate for `api.openai.com` on the fly (using `rcgen`) signed by its local CA
5. Agent validates the cert against the local CA it was pre-configured to trust
6. Gateway opens its own TLS connection to the real `api.openai.com`
7. Now the gateway can see the plaintext request content

### Installing the Local CA

For agents to trust the gateway's self-signed certificates, install the local CA in the agent's trust store:

```bash
# Export the gateway's CA certificate
curl http://localhost:7071/api/v1/gateway/ca > agentum-local-ca.crt

# Python: set SSL_CERT_FILE
export SSL_CERT_FILE=/path/to/agentum-local-ca.crt

# Node.js: set NODE_EXTRA_CA_CERTS
export NODE_EXTRA_CA_CERTS=/path/to/agentum-local-ca.crt

# System-wide (Ubuntu)
sudo cp agentum-local-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

---

## Shadow Agent Detection

The gateway passively fingerprints traffic looking for unregistered AI agents:

**Fingerprinting signals:**
- HTTP `User-Agent` headers matching known frameworks (LangChain, CrewAI, AutoGen, etc.)
- JSON-RPC patterns in request bodies (MCP tool call signatures)
- Characteristic header sets used by specific SDK versions
- Request timing patterns (burst frequency, delay distribution)

When detected, the gateway:
1. Creates a `shadow_agents` record
2. Generates a `shadow_agent_detected` alert
3. Continues to serve the traffic (in observe mode) or blocks it (in enforce mode)

Shadow agents appear in `GET /api/v1/shadow` and can be promoted via `POST /api/v1/shadow/{id}/promote`.

---

## Failure Modes

| Scenario | Gateway Behavior |
|---|---|
| No JWT provided | 401 Unauthorized |
| JWT expired | 401 Unauthorized |
| JWT JTI in revocation blocklist | 401 Unauthorized |
| No Cedar policy for agent | 403 Forbidden ("no policy loaded") |
| Cedar policy denies | 403 Forbidden |
| Upstream unreachable | 502 Bad Gateway (logged) |
| Upstream TLS error | 502 Bad Gateway (logged) |
| PII detected in response | Response returned with PII redacted; audit event created |
| HITL gate triggered | Request held pending approval (up to timeout) |
| Gateway memory pressure | Buffer pool degrades to per-request allocation (no crash) |

---

## Observability

### Logs

All decisions are logged at `DEBUG` level in structured JSON:

```json
{
  "level": "DEBUG",
  "timestamp": "2025-01-15T10:00:00.123Z",
  "agent_id": "550e8400-...",
  "method": "GET",
  "host": "api.openai.com",
  "path": "/v1/models",
  "decision": "allow",
  "rule_id": "p1",
  "latency_us": 245,
  "cache_hit": true
}
```

### Metrics

Available at `http://localhost:7071/metrics`:

```
agentum_gateway_requests_total{decision="allow|deny",cache="hit|miss"}
agentum_gateway_latency_us{quantile="0.5|0.95|0.99"}
agentum_gateway_tls_handshakes_total
agentum_gateway_upstream_errors_total{type="connection|timeout|tls"}
agentum_gateway_pii_detections_total{class="SSN|CREDIT_CARD|..."}
agentum_gateway_connections_active
agentum_gateway_pool_size{pool="upstream|buffer"}
```
