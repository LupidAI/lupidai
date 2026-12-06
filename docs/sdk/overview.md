# SDK Overview

Agentum provides SDKs for multiple languages to help AI agents authenticate, authorize, and route traffic through the Agentum control plane.

---

## Two Integration Patterns

### Pattern 1: Gateway Proxy (Recommended for Most Agents)

Configure your agent's HTTP client to use the **HTTPS Gateway** (`localhost:7070`) as a proxy. All outbound HTTP traffic is automatically intercepted, authenticated, authorized, and audited.

**Pros:**
- Zero code changes to existing agent logic
- Automatic enforcement on all HTTP calls
- PII/PHI scanning included
- Full audit trail

**Cons:**
- Requires TLS interception (MITM proxy)
- Adds ~1ms overhead per request (gateway evaluation)
- Requires local CA trust in agent environment

```python
# Python — 3 lines to integrate any agent
import os
os.environ["HTTPS_PROXY"] = "http://localhost:7070"
os.environ["HTTP_PROXY"] = "http://localhost:7070"
# All requests from this process now go through Agentum
```

### Pattern 2: SDK with Explicit Authorization

Use the language-specific SDK to explicitly check authorization before each operation. Better for:
- Agents that don't use HTTP (e.g., database access via driver)
- Fine-grained authorization (per-function, not per-HTTP-request)
- Integration with the local PDP sidecar for sub-millisecond decisions

```rust
// Rust SDK — explicit authorization check
let decision = agentum_client.authorize("http.post", "api.stripe.com").await?;
if decision.is_deny() {
    return Err("Operation not permitted by Agentum policy");
}
// Proceed with the operation
```

---

## Supported Languages

| Language | Status | Integration |
|---|---|---|
| **Rust** | ✅ Stable | Tower middleware, Session guard |
| **Python** | ✅ Stable | LangChain, CrewAI, AutoGen, raw requests |
| **TypeScript/Node.js** | ⚠️ Scaffold | Proxy config helper |
| **Go** | ⚠️ Scaffold | HTTP proxy wrapper |
| **Java** | ⚠️ Scaffold | HttpClient proxy config |
| **Kotlin** | ⚠️ Scaffold | OkHttp proxy config |
| **Swift** | ⚠️ Scaffold | URLSession proxy config |
| **.NET/C#** | ⚠️ Scaffold | HttpClient proxy config |
| **PHP** | ⚠️ Scaffold | Guzzle proxy config |
| **Ruby** | ⚠️ Scaffold | Net::HTTP proxy config |
| **Dart** | ⚠️ Scaffold | HttpClient proxy config |
| **C++** | ⚠️ Scaffold | libcurl proxy config |
| **PowerShell** | ⚠️ Scaffold | Invoke-WebRequest proxy |

---

## The Adoption Path

Agentum is designed to be adopted incrementally in three stages:

### Stage 1: Observe
Route traffic through the gateway in observe mode. All requests are logged and evaluated, but nothing is blocked. Use this to:
- Discover what your agents are actually calling
- Identify shadow agents
- Build a baseline of normal behavior

```bash
# Set gateway to observe mode (log but don't block)
export AGENTUM_ENFORCE_MODE=observe
```

### Stage 2: Detect
Review the audit trail and alerts. Identify:
- Agents accessing unexpected resources
- Policy violations that would be blocked
- Shadow agents to promote to the registry

### Stage 3: Enforce
Enable policy enforcement. Add Cedar policies for each agent. The kill switch and HITL are now active.

```bash
# Enable full enforcement
export AGENTUM_ENFORCE_MODE=enforce
```

---

## Authentication for Agents

Agents authenticate to the gateway using JWT tokens. The recommended flow:

1. **Register agent** via `POST /api/v1/agents` (one time, at deployment)
2. **Issue session JWT** via `POST /api/v1/sessions` (at agent startup)
3. **Include JWT in every request** as `Authorization: Bearer <jwt>`

The JWT contains:
- `sub`: agent UUID
- `jti`: unique ID for revocation
- `iat`/`exp`: issued at / expiry
- Network context (IP, user agent)

---

## Environment Variables for Agent Integration

All SDKs read from common environment variables:

```env
AGENTUM_GATEWAY_URL=http://localhost:7070      # Gateway proxy URL
AGENTUM_API_URL=http://localhost:7071          # API URL (for SDK registration)
AGENTUM_AGENT_ID=550e8400-...                  # Agent UUID (from registration)
AGENTUM_AGENT_JWT=eyJhbGci...                 # Session JWT (issued at startup)
AGENTUM_PDP_URL=http://localhost:7080          # Local PDP URL (optional)
```
